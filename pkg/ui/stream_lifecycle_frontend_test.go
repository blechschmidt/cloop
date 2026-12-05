package ui

// The dashboard's realtime stream lifecycle (Task 51).
//
// The report: "Completed tasks of some projects do not show in the cloop UI
// when selecting 'Show completed'". The hub was serving every task — the API,
// the WebSocket burst and the database all agreed — so what went missing went
// missing in the page, and only for a project the user had been in and out of.
//
// Two defects, driven here rather than grepped because both are about when a
// stream exists and in which order frames arrive, which no assertion about the
// text of the frontend can express:
//
//   1. Every project switch leaked the stream it switched away from, so a page
//      accumulated live project-scoped subscriptions until the hub's per-IP
//      WebSocket cap (config.WebSocketConnsPerIPDefault = 8, a budget shared
//      by all of one person's tabs) refused it any more. A project opened
//      after that had no stream of its own.
//   2. A state_diff that arrived with no local state to merge into was merged
//      into an empty object anyway, so the plan became the few tasks the delta
//      named. The opening task_update is the only full state a stream carries
//      and Task 20134 removed the per-switch /api/state refetch, so nothing
//      put the project's completed tasks back for as long as the page lived.
//
// The scenarios fail before the fix and pass after it; each case records what
// it produced before, so a future reader can tell a regression from a harness
// problem.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

type streamLifecycleResult struct {
	Opened   int      `json:"opened"`
	Live     int      `json:"live"`
	LiveURLs []string `json:"liveURLs"`
	Rendered []int    `json:"rendered"`

	BeforeDelta      []int    `json:"beforeDelta"`
	RightAfterDelta  []int    `json:"rightAfterDelta"`
	StateReads       []string `json:"stateReads"`
	ShowingCompleted bool     `json:"showingCompleted"`

	Label           string `json:"label"`
	ReadsByThePress int    `json:"readsByThePress"`

	Connected bool `json:"connected"`

	Error string `json:"error"`
}

// TestDashboard_StreamLifecycle is the regression test for the report.
func TestDashboard_StreamLifecycle(t *testing.T) {
	t.Parallel()

	results := runStreamLifecycleScenarios(t)

	const wantScenarios = 6
	if len(results) != wantScenarios {
		t.Errorf("scenario drift: testdata/stream_lifecycle_scenarios.js produced %d results, "+
			"this file asserts on %d — a scenario without an assertion proves nothing",
			len(results), wantScenarios)
	}
	for name, r := range results {
		if r.Error != "" {
			t.Fatalf("scenario %s threw in the browser shim:\n%s", name, r.Error)
		}
	}

	// ── one stream per page ──────────────────────────────────────────────────
	//
	// Stated as a count rather than as "the old socket was closed", because
	// the count is what the hub's cap is spent on and what the leak grew.
	for _, tc := range []struct {
		scenario string
		before   string
	}{{
		scenario: "switching_leaves_one_stream",
		before:   "3 live sockets — alpha's, beta's and alpha's again, all still subscribed",
	}, {
		scenario: "many_switches_still_one_stream",
		before:   "5 live sockets here, and 8 in a browser — the hub's whole per-IP budget, held by one page",
	}} {
		t.Run(tc.scenario, func(t *testing.T) {
			got := results[tc.scenario]
			if got.Live != 1 {
				t.Errorf("%d live streams after the switches, want 1: %v\n"+
					"  every extra one is a subscription to a project the user has left, "+
					"and one of the %d connections the hub admits per IP\n"+
					"  before the fix: %s",
					got.Live, got.LiveURLs, 8, tc.before)
			}
			// The surviving stream must be the one the page is actually using,
			// not simply the last one opened: a guard that closed the new
			// socket would also report Live == 1.
			if len(got.Rendered) == 0 {
				t.Errorf("the Tasks tab is empty after the switches — the stream that "+
					"survived is not the one the page needs (live: %v)", got.LiveURLs)
			}
		})
	}

	t.Run("delta_without_state_does_not_become_the_plan", func(t *testing.T) {
		got := results["delta_without_state_does_not_become_the_plan"]
		// The whole plan, completed tasks included, is what the user asked to
		// see. 204 alone is the bug: the one task the delta named.
		want := []int{201, 202, 203, 204}
		if !sameInts(got.Rendered, want) {
			t.Errorf("Tasks tab holds %v, want %v\n"+
				"  before the fix: [] — the plan became the delta, which named one id the "+
				"page did not hold, so the list was the empty set; a delta that added a "+
				"task left exactly that task. Either way the project's completed tasks "+
				"were gone and \"Show completed\" had nothing to show\n"+
				"  (right after the delta: %v, before it: %v)",
				got.Rendered, want, got.RightAfterDelta, got.BeforeDelta)
		}
		// A delta with no baseline is a hole; the fix is that the client goes
		// and reads what it is missing.
		if len(got.StateReads) == 0 {
			t.Errorf("the client never read /api/state after being handed a delta it had " +
				"no state for — without that read nothing restores the plan, because the " +
				"opening task_update is the only full state a stream carries")
		}
		if !got.ShowingCompleted {
			t.Errorf("the completed-tasks toggle came back off (label says hidden); the " +
				"recovery must not undo what the user selected")
		}
	})

	t.Run("show_completed_before_any_state", func(t *testing.T) {
		got := results["show_completed_before_any_state"]
		if got.ReadsByThePress != 1 {
			t.Errorf("pressing Show completed with no state loaded made %d reads of "+
				"/api/state, want exactly 1\n"+
				"  before the fix: 0 — the press moved the label and did nothing else, "+
				"which is what \"I select Show completed and nothing shows\" is",
				got.ReadsByThePress)
		}
		if got.Label != "Hide completed" {
			t.Errorf("toggle label is %q after the press, want %q", got.Label, "Hide completed")
		}
		want := []int{201, 202, 203, 204}
		if !sameInts(got.Rendered, want) {
			t.Errorf("Tasks tab holds %v after the press, want %v — the press should take "+
				"effect as soon as the state it asked for lands", got.Rendered, want)
		}
	})

	// ── the guards must not cost the working path anything ──────────────────

	t.Run("delta_with_state_still_merges", func(t *testing.T) {
		got := results["delta_with_state_still_merges"]
		want := []int{201, 202, 203, 204, 205}
		if !sameInts(got.Rendered, want) {
			t.Errorf("Tasks tab holds %v, want %v — a delta the page can apply must still "+
				"be applied, or every update would cost a full state read", got.Rendered, want)
		}
		if len(got.StateReads) != 0 {
			t.Errorf("a delta with a baseline triggered %d /api/state reads (%v), want none — "+
				"a project under a live run pushes a delta a second, and a read per delta "+
				"is a request storm", len(got.StateReads), got.StateReads)
		}
	})

	t.Run("live_stream_survives_the_switch", func(t *testing.T) {
		got := results["live_stream_survives_the_switch"]
		if got.Live != 1 {
			t.Errorf("%d live streams, want 1 (%v)", got.Live, got.LiveURLs)
		}
		want := []int{201, 202, 203, 204}
		if !sameInts(got.Rendered, want) {
			t.Errorf("Tasks tab holds %v, want %v — the stream the page switched *to* must "+
				"keep updating it", got.Rendered, want)
		}
		if !got.Connected {
			t.Errorf("the live indicator reads disconnected while the page's own stream is " +
				"open — a superseded socket's late close must not speak for the live one")
		}
	})
}

// runStreamLifecycleScenarios assembles the served bundle, runs the scenarios
// in node and returns them by name.
func runStreamLifecycleScenarios(t *testing.T) map[string]streamLifecycleResult {
	t.Helper()

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; cannot drive the bundle")
	}

	dir := t.TempDir()
	bundle := filepath.Join(dir, "bundle.js")
	if err := os.WriteFile(bundle, []byte(loadAssets().bundle), 0o644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	shim, err := filepath.Abs("testdata/domshim.js")
	if err != nil {
		t.Fatalf("resolve shim: %v", err)
	}
	scenarios, err := filepath.Abs("testdata/stream_lifecycle_scenarios.js")
	if err != nil {
		t.Fatalf("resolve scenarios: %v", err)
	}

	cmd := exec.Command(node, scenarios, shim, bundle)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("running the scenarios failed: %v\nstdout:\n%s\nstderr:\n%s", err, out, stderr)
	}

	var results map[string]streamLifecycleResult
	if err := json.Unmarshal(out, &results); err != nil {
		t.Fatalf("scenario output is not JSON: %v\n%s", err, out)
	}
	return results
}
