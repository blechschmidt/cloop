package openrouter

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/blechschmidt/cloop/pkg/provider"
)

// reasoned is a streamed chunk carrying reasoning: the plain field, the list
// of details, or both, as OpenRouter sends them.
func reasoned(delta string) string {
	return `data: {"id":"gen-1","model":"anthropic/claude-opus-5.5","choices":[{"index":0,"delta":{"content":"",` + delta + `}}]}` + "\n\n"
}

// TestAWatchedCallShowsReasoning (Task 20559): the reasoning OpenRouter passes
// on, whichever field it comes in and once where it comes in both, then the
// answer — with the result and the request an unwatched call has, but for the
// stream it is watched through.
func TestAWatchedCallShowsReasoning(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		sse(w,
			reasoned(`"reasoning":"Every label ","reasoning_details":[{"type":"reasoning.text","text":"Every label "}]`),
			reasoned(`"reasoning_details":[{"type":"reasoning.summary","summary":"is wrong."},{"type":"reasoning.encrypted","data":"eyJ4"}]`),
			chunk("Draw from ", ""), chunk("Mixed.", ""), chunk("", "stop"), "data: [DONE]\n\n")
	})
	p := newTestProvider(t, f, nil)
	var got []provider.Activity
	res, err := p.Complete(context.Background(), "which box?", provider.Options{OnActivity: func(a provider.Activity) { got = append(got, a) }})
	if err != nil {
		t.Fatal(err)
	}
	think, text := provider.ActivityThinking, provider.ActivityText
	want := []provider.Activity{
		{Kind: think, Text: "Every label "}, {Kind: think, Text: "is wrong."}, {Kind: think, End: true},
		{Kind: text, Text: "Draw from "}, {Kind: text, Text: "Mixed."}, {Kind: text, End: true},
	}
	if !slices.Equal(got, want) {
		t.Errorf("shown %+v\nwant %+v", got, want)
	}
	if res.Output != "Draw from Mixed." {
		t.Errorf("output = %q", res.Output)
	}
	body := f.requests()[0].Body
	if body["stream"] != true {
		t.Error("a watched call did not stream")
	}
	if r, asked := body["reasoning"]; asked {
		t.Errorf("watching changed how the model reasons: reasoning = %v", r)
	}
}

// TestAWatchedCallIsRetriedPartWay: nobody was handed half an answer, so a
// stream that breaks off is repeated as a call that does not stream is.
func TestAWatchedCallIsRetriedPartWay(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, n int) {
		if n == 1 {
			sse(w, chunk("half an ans", "")) // and the connection closes
			return
		}
		sse(w, chunk("whole", ""), chunk("", "stop"), "data: [DONE]\n\n")
	})
	p := newTestProvider(t, f, nil)
	var got []provider.Activity
	res, err := p.Complete(context.Background(), "hi", provider.Options{OnActivity: func(a provider.Activity) { got = append(got, a) }})
	if err != nil || res.Output != "whole" {
		t.Fatalf("Complete = %+v, %v", res, err)
	}
	text := provider.ActivityText
	if want := []provider.Activity{{Kind: text, Text: "half an ans"}, {Kind: text, End: true}, {Kind: text, Text: "whole"}, {Kind: text, End: true}}; !slices.Equal(got, want) {
		t.Errorf("shown %+v\nwant %+v", got, want)
	}
}
