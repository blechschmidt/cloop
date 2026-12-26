package mock

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/blechschmidt/cloop/pkg/provider"
)

// TestAScriptedThoughtIsShown (Task 20559): the mock provider lets a project be
// watched thinking without a model: what a rule thinks, then what it answers.
func TestAScriptedThoughtIsShown(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "responses.yaml")
	if err := os.WriteFile(path, []byte("rules:\n- substring: label\n  thinking: The label is wrong.\n  response: Draw from Mixed.\ndefault: ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := New(path)
	think, text := provider.ActivityThinking, provider.ActivityText
	for prompt, want := range map[string][]provider.Activity{
		"which label?":   {{Kind: think, Text: "The label is wrong.", End: true}, {Kind: text, Text: "Draw from Mixed.", End: true}},
		"anything else?": {{Kind: text, Text: "ok", End: true}},
	} {
		var shown []provider.Activity
		res, err := p.Complete(context.Background(), prompt, provider.Options{OnActivity: func(a provider.Activity) { shown = append(shown, a) }})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(shown, want) {
			t.Errorf("%s: shown %+v, want %+v", prompt, shown, want)
		}
		unwatched, err := p.Complete(context.Background(), prompt, provider.Options{})
		if err != nil || unwatched.Output != res.Output || res.Output != want[len(want)-1].Text {
			t.Errorf("%s: watched %q, unwatched %q (%v)", prompt, res.Output, unwatched.Output, err)
		}
	}
}
