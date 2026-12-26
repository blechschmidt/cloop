package ui

// Watching an agent think (Task 20559), the hub's side of it: the option a
// person switches in the dashboard, and the output that carries what is shown.

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// TestOptionsToggle_ExposeThinking: the option is stored through its own setter,
// so no save of an older copy undoes it; open dashboards hear of it; and the
// audit trail says who switched it, when it was switched and not when it was
// pressed.
func TestOptionsToggle_ExposeThinking(t *testing.T) {
	dir := setupProjectDir(t, cloopGoal, nil)
	hubWithControlPlane(t, dir)
	srv := New(dir, 0, "")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	watching := subscribe(t, srv, dir, "someone@example.com")
	run, err := state.Load(dir) // a run's copy, read before the toggle
	if err != nil {
		t.Fatal(err)
	}
	if st := apiGET(t, ts, "/api/state"); st["expose_thinking"] != nil {
		t.Errorf("a project that never asked for it: expose_thinking = %v", st["expose_thinking"])
	}

	toggle := func(on bool) {
		t.Helper()
		if body := apiPOST(t, ts, "/api/options/toggle", map[string]any{"flag": "expose_thinking", "value": on}); body["ok"] != true || body["expose_thinking"] != on {
			t.Fatalf("toggle %v = %v", on, body)
		}
		if got := loadStateOrFail(t, dir).ExposeThinking; got != on {
			t.Fatalf("the project has %v after it was switched to %v", got, on)
		}
	}
	toggle(true)
	told := false
	for _, m := range drainWSMessages(watching) {
		told = told || m.Type == "state_diff" && strings.Contains(string(m.Data), `"expose_thinking":true`)
	}
	if !told {
		t.Error("an open dashboard was not told")
	}
	apiPOST(t, ts, "/api/options/toggle", map[string]any{"flag": "auto_evolve", "value": true})
	if err := run.SaveDirect(); err != nil {
		t.Fatal(err)
	}
	if !loadStateOrFail(t, dir).ExposeThinking {
		t.Error("the save of a stale copy switched the option off")
	}
	toggle(true) // pressed again: nothing changes
	toggle(false)
	toggle(false)

	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, _, err := db.ListAuditEvents(statedb.AuditFilter{EventType: "project.expose_thinking"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows { // oldest first
		var p struct {
			Path    string `json:"path"`
			Enabled *bool  `json:"enabled"`
		}
		if err := json.Unmarshal([]byte(r.Payload), &p); err != nil || p.Enabled == nil {
			t.Fatalf("payload %s (%v)", r.Payload, err)
		}
		if p.Path != dir || r.EntityType != "project" || r.Actor == "" {
			t.Errorf("row %+v is not about %s", r, dir)
		}
		got = append(got, fmt.Sprint(*p.Enabled))
	}
	if strings.Join(got, " ") != "true false" {
		t.Errorf("the audit trail has %q, want the two switches", got)
	}
}

// TestTheHubsOwnLogLeavesTheAgentsThoughtsOut: a hub writes the output of the
// runs it follows to its log too. What an agent thinks is for the people who may
// see its project, and an operator's journal is not where they are.
func TestTheHubsOwnLogLeavesTheAgentsThoughtsOut(t *testing.T) {
	dir := setupProjectDir(t, "watched", nil)
	srv := New(dir, 0, "")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = w
	lines := make(chan executor.LogLine, 8)
	for _, chunk := range []string{"━━━ Task 1 ━━━\n  💭#1 the key is in", " .env\n  🔧#1 Bash cat .env\nansw", "er\nno newline"} {
		lines <- executor.LogLine{Text: chunk}
	}
	close(lines)
	srv.consumeRunOutput(dir, newHarnessExec("gone", executor.KindLocalProcess, executor.IsolationNone), "h", lines, nil)
	os.Stderr = stderr
	_ = w.Close()
	logged := make([]byte, 64<<10)
	n, _ := r.Read(logged)
	got := string(logged[:n])
	if !strings.Contains(got, "━━━ Task 1 ━━━\nanswer\nno newline") || strings.Contains(got, ".env") {
		t.Errorf("the hub logged %q", got)
	}
	if live := strings.Join(srv.liveLogReplay(dir), ""); !strings.Contains(live, "  💭#1 the key is in .env\n") {
		t.Errorf("the project's live output is %q", live)
	}
}
