package ollama

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/blechschmidt/cloop/pkg/provider"
)

// chunks answers with a stream of Ollama's chunks, one line each.
func chunks(w http.ResponseWriter, lines ...string) {
	w.Header().Set("Content-Type", "application/x-ndjson")
	for _, l := range lines {
		fmt.Fprintln(w, l)
		w.(http.Flusher).Flush()
	}
}

var thoughtfulAnswer = []string{
	`{"message":{"role":"assistant","content":"","thinking":"The label "}}`,
	`{"message":{"role":"assistant","content":"","thinking":"is wrong."}}`,
	`{"message":{"role":"assistant","content":"Draw from "}}`,
	`{"message":{"role":"assistant","content":"Mixed."}}`,
	`{"message":{"role":"assistant","content":""},"done":true,"prompt_eval_count":12,"eval_count":34}`,
}

// TestAWatchedCallShowsThinking (Task 20559): a reasoning model's thinking, then
// its answer, as they are written, and the result an unwatched call returns.
func TestAWatchedCallShowsThinking(t *testing.T) {
	_, p := makeServer(t, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Stream bool `json:"stream"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !body.Stream {
			t.Errorf("a watched call did not stream (%v)", err)
		}
		chunks(w, thoughtfulAnswer...)
	})
	var got []provider.Activity
	res, err := p.Complete(context.Background(), "which box?", provider.Options{OnActivity: func(a provider.Activity) { got = append(got, a) }})
	if err != nil {
		t.Fatal(err)
	}
	think, text := provider.ActivityThinking, provider.ActivityText
	if want := []provider.Activity{
		{Kind: think, Text: "The label "}, {Kind: think, Text: "is wrong."},
		{Kind: text, Text: "Draw from "}, {Kind: text, Text: "Mixed."},
	}; !slices.Equal(got, want) {
		t.Errorf("shown %+v\nwant %+v", got, want)
	}
	if res.Output != "Draw from Mixed." || res.InputTokens != 12 || res.OutputTokens != 34 {
		t.Errorf("result = %+v", res)
	}
}

// TestAWatchedCallIsRetried: streaming is how it is watched, not a reason to
// fail where the same call unwatched would be repeated — nor to take the part
// of an answer that came before the connection closed for the answer.
func TestAWatchedCallIsRetried(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(w http.ResponseWriter)
	}{
		{"refused", func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }},
		{"broken off", func(w http.ResponseWriter) { chunks(w, `{"message":{"content":"half "}}`) }},
	} {
		provider.GetBreaker(ProviderName).Reset()
		var calls atomic.Int32
		_, p := makeServer(t, func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				tc.fail(w)
				return
			}
			chunks(w, thoughtfulAnswer...)
		})
		res, err := p.Complete(context.Background(), "p", provider.Options{OnActivity: func(provider.Activity) {}})
		if err != nil || res.Output != "Draw from Mixed." || calls.Load() != 2 {
			t.Errorf("%s: %+v, %v after %d calls", tc.name, res, err, calls.Load())
		}
	}
}

// TestAStreamThatBreaksOffIsAnError: whoever took the answer token by token has
// part of one, and is told so instead of being handed it as the whole.
func TestAStreamThatBreaksOffIsAnError(t *testing.T) {
	_, p := makeServer(t, func(w http.ResponseWriter, r *http.Request) { chunks(w, `{"message":{"content":"half "}}`) })
	var tokens strings.Builder
	res, err := p.Complete(context.Background(), "p", provider.Options{OnToken: func(s string) { tokens.WriteString(s) }})
	if err == nil || !strings.Contains(err.Error(), "ended before the answer did") {
		t.Errorf("Complete = %+v, %v", res, err)
	}
	if tokens.String() != "half " {
		t.Errorf("tokens %q", tokens.String())
	}
}
