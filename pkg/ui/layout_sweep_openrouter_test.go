package ui

// The OpenRouter model picker in the layout sweep (Task 20551): the sweep's
// hub asks a fake OpenRouter whose catalog is as long as the fixture's content
// — slugs at the validator's length, display names made of the sweep's long
// strings (or, in the XSS crawl, its hostile ones) — so the Provider & Model
// dialog is laid out with the picker's list open and full.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/provider/openrouter"
)

// layoutORAuthor is the author part of the fixture catalog's slugs: unbroken,
// as a real slug is.
const layoutORAuthor = "internal-platform-observability-ingest-pipeline-research-lab"

// startLayoutOpenRouter serves a catalog for the sweep's hub and returns its
// API root and the display name the driver waits for in the list, as the list
// shows it.
func startLayoutOpenRouter(t *testing.T, s sweepStrings) (api, name string) {
	t.Helper()
	names := []string{s.TaskTitle, s.RiskTaskTitle, s.Device, s.URL, s.RepoPath, s.Secret, s.Email, s.Image}
	var rows []map[string]any
	for i := 0; i < 40; i++ {
		slug := fmt.Sprintf("%s/reconcile-loop-backpressure-reasoning-model-%02d-2026-preview", layoutORAuthor, i)
		if i%3 == 0 {
			slug += ":free"
		}
		// Every slug the hub keeps must be one it would send.
		if err := openrouter.ValidateModel(slug); err != nil {
			t.Fatalf("the fixture's slug %q: %v", slug, err)
		}
		row := map[string]any{
			"id": slug, "name": names[i%len(names)], "context_length": 1048576 + i,
			"pricing": map[string]any{"prompt": "0.000004", "completion": "0.00002"},
		}
		if i == 1 {
			row["pricing"] = map[string]any{"prompt": "-1", "completion": "-1"}
		}
		rows = append(rows, row)
	}
	body, err := json.Marshal(map[string]any{"data": rows})
	if err != nil {
		t.Fatal(err)
	}
	// The hub's key's figures, for the Budget tab: a limit, the spend of
	// each window, and today's free-model requests.
	key, err := json.Marshal(map[string]any{"data": map[string]any{
		"label": "sk-or-v1-abc...xyz", "limit": 250, "limit_remaining": 187.25, "limit_reset": "monthly",
		"usage": 1062.75, "usage_daily": 3.5, "usage_weekly": 21.75, "usage_monthly": 62.75,
		"free_model_daily_requests": map[string]any{"used": 412, "limit": 1000, "remaining": 588},
		"expires_at":                "2027-06-30T00:00:00Z",
	}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/models"):
			_, _ = w.Write(body)
		case strings.HasSuffix(r.URL.Path, "/key"):
			_, _ = w.Write(key)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	// As the hub shows it: a name is cut to its length and cleaned, which the
	// XSS crawl's names, longer than that, are.
	return srv.URL + "/api/v1", openrouter.CleanModelName(names[0])
}

// seedLayoutOpenRouterKey stores the hub's OpenRouter key under a name as long
// as the fixture's, for the Secrets tab's OpenRouter card and the Budget tab.
func seedLayoutOpenRouterKey(t *testing.T, ts *httptest.Server, s sweepStrings) {
	t.Helper()
	seedHub(t, ts, http.MethodPost, "/api/secrets", jsonBody(t, map[string]any{
		"name": s.Secret + "_openrouter", "kind": "openrouter_api_key", "payload": orKey(20551), "personal": false}))
}
