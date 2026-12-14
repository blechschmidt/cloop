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
