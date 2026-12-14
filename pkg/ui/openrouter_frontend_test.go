package ui

// The dashboard's OpenRouter views under testdata/domshim.js (Task 20551): the
// cost card priced from OpenRouter's catalog, and a key's figures arriving by
// push rather than by polling. testdata/openrouter_scenarios.js drives them.

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type orCostCard struct {
	Shown bool   `json:"shown"`
	Text  string `json:"text"`
}

type orScenario struct {
	Before     orCostCard `json:"before"`
	After      orCostCard `json:"after"`
	Models     int        `json:"models"`
	Key        int        `json:"key"`
	First      string     `json:"first"`
	Pushed     string     `json:"pushed"`
	AskedFirst int        `json:"askedFirst"`
	AskedAfter int        `json:"askedAfter"`
	XSS        any        `json:"xss"`
	Error      string     `json:"error"`
}

func runOpenRouterScenarios(t *testing.T) map[string]orScenario {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; cannot drive the bundle")
	}
	dir := t.TempDir()
	bundle := filepath.Join(dir, "bundle.js")
	if err := os.WriteFile(bundle, []byte(loadAssets().bundle), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, node, mustAbs(t, "testdata/openrouter_scenarios.js"),
		mustAbs(t, "testdata/domshim.js"), bundle).Output()
	if err != nil {
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("running the scenarios failed: %v\nstdout:\n%s\nstderr:\n%s", err, out, stderr)
	}
	var results map[string]orScenario
	if err := json.Unmarshal(out, &results); err != nil {
		t.Fatalf("scenario output is not JSON: %v\n%s", err, out)
	}
	for name, r := range results {
		if r.Error != "" {
			t.Fatalf("scenario %s threw: %s", name, r.Error)
		}
	}
	return results
}

// TestDashboard_OpenRouterPricesFeedTheCostCard: an OpenRouter project's
// estimated cost is priced from OpenRouter's catalog — none before it has
// loaded, $4 + $10 for a million tokens in and half a million out at $4/$20
// per million after — and a model whose price varies has no estimate. A
// viewer, who may not read the catalog, has none and asks for none.
func TestDashboard_OpenRouterPricesFeedTheCostCard(t *testing.T) {
	results := runOpenRouterScenarios(t)

	r := results["the_cost_card_is_priced_from_the_catalog"]
	if r.Before.Shown {
		t.Errorf("before the catalog the cost card shows %q; there is no price for the model yet", r.Before.Text)
	}
	if !r.After.Shown || r.After.Text != "$14.00" || r.Models != 1 {
		t.Errorf("after the catalog the cost card = %+v after %d catalog reads; want $14.00 after one", r.After, r.Models)
	}
	if r.XSS != nil {
		t.Errorf("a model's name ran script: %v", r.XSS)
	}
	if u := results["an_unpriced_model_has_no_estimate"]; u.After.Shown {
		t.Errorf("a model whose price varies is estimated at %q", u.After.Text)
	}
	if v := results["a_viewer_asks_nothing"]; v.Models != 0 || v.Key != 0 || v.After.Shown {
		t.Errorf("a viewer asked for the catalog %d and the key %d times, and sees the cost card %+v; want neither and none",
			v.Models, v.Key, v.After)
	}
}

// TestDashboard_OpenRouterFiguresArriveByPush: the Budget tab reads the key's
// figures once, draws the hub's push of newer ones as text, and asks for
// nothing more while it stays open.
func TestDashboard_OpenRouterFiguresArriveByPush(t *testing.T) {
	r := runOpenRouterScenarios(t)["the_figures_arrive_by_push"]
	if !strings.Contains(r.First, "$31.50 of $50.00") || !strings.Contains(r.First, "openrouter-key-alice") {
		t.Errorf("the figures read once:\n%s", r.First)
	}
	if !strings.Contains(r.Pushed, "$12.75 of $50.00") || strings.Contains(r.Pushed, "<img") {
		t.Errorf("the pushed figures, with a hostile secret name:\n%s", r.Pushed)
	}
	if r.AskedFirst != 1 || r.AskedAfter != 1 {
		t.Errorf("the key was asked for %d times, then %d after the push and a wait; want once", r.AskedFirst, r.AskedAfter)
	}
	if r.XSS != nil {
		t.Errorf("a pushed name ran script: %v", r.XSS)
	}
}

// cardWords is what harness_card_scenarios.js reads off the credential card
// and its dialog.
type cardWords struct {
	Card struct {
		Label string `json:"label"`
		Title string `json:"title"`
	} `json:"card"`
	Dialog struct {
		Title       string `json:"title"`
		Intro       string `json:"intro"`
		Placeholder string `json:"placeholder"`
		Hint        string `json:"hint"`
		Relay       string `json:"relay"`
		None        string `json:"none"`
	} `json:"dialog"`
	Error string `json:"error"`
}

// TestDashboard_CredentialCardIsWordedForItsProvider: an openrouter project's
// credential card and dialog ask for the person's OpenRouter key — titled for
// it, taking an sk-or-v1-… key, listing the hub's OpenRouter models and
// offering no per-project narrowing, which the relay does not apply to
// OpenRouter — where they used to ask for a Claude credential from `claude
// setup-token`. A claudecode project's are as they were.
func TestDashboard_CredentialCardIsWordedForItsProvider(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; cannot drive the panel")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, node, mustAbs(t, "testdata/harness_card_scenarios.js"),
		mustAbs(t, "testdata/domshim.js"), mustAbs(t, "assets/js/deferred/harness.js")).Output()
	if err != nil {
		t.Fatalf("running the scenarios failed: %v\n%s", err, out)
	}
	var results map[string]cardWords
	if err := json.Unmarshal(out, &results); err != nil {
		t.Fatalf("scenario output is not JSON: %v\n%s", err, out)
	}
	or, cc := results["openrouter"], results["claudecode"]
	for name, r := range results {
		if r.Error != "" {
			t.Fatalf("scenario %s threw: %s", name, r.Error)
		}
	}
	if or.Card.Label != "OpenRouter key" || or.Dialog.Title != "OpenRouter key" {
		t.Errorf("an openrouter project's card is %q and its dialog %q; want both titled OpenRouter key",
			or.Card.Label, or.Dialog.Title)
	}
	if or.Dialog.Placeholder != "sk-or-v1-…" || !strings.Contains(or.Dialog.Hint, "openrouter.ai/settings/keys") {
		t.Errorf("the dialog asks to paste %q: %q", or.Dialog.Placeholder, or.Dialog.Hint)
	}
	if !strings.Contains(or.Card.Title, "reaches OpenRouter with openrouter-alice") ||
		!strings.Contains(or.Dialog.Intro, "no OpenRouter key of its own") {
		t.Errorf("the card's title %q and the dialog's intro %q", or.Card.Title, or.Dialog.Intro)
	}
	if !strings.Contains(or.Dialog.Relay, "anthropic/*, openai/*") || strings.Contains(or.Dialog.Relay, "hcModels") {
		t.Errorf("the dialog's relay box lists %q; want the hub's OpenRouter models and no narrowing field",
			or.Dialog.Relay)
	}
	for _, s := range []string{or.Card.Label, or.Card.Title, or.Dialog.Title, or.Dialog.Intro, or.Dialog.Hint,
		or.Dialog.Placeholder, or.Dialog.Relay, or.Dialog.None} {
		if strings.Contains(s, "Claude") || strings.Contains(s, "claude") || strings.Contains(s, "sk-ant") {
			t.Errorf("an openrouter project's card or dialog speaks of Claude: %q", s)
		}
	}
	if cc.Card.Label != "Claude credential" || cc.Dialog.Placeholder != "sk-ant-oat01-… or sk-ant-api03-…" ||
		!strings.Contains(cc.Dialog.Relay, "hcModels") {
		t.Errorf("a claudecode project's card changed: %+v", cc)
	}
}
