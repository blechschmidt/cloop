package ui

// Browser gate for the dashboard's addresses (Task 20534): the address bar
// names the project, tab and task on screen; clicking around writes it, one
// history entry per press; the browser's Back and Forward walk the views; a
// reload and a page opened from a copied address land on the same view. See
// testdata/address_browser.js for what is driven, and deeplink_frontend_test.go
// for the logic in the Node shim. Skips without Chrome or node, like every
// browser gate.

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/multiui"
)

// addressStep is what the driver reads off the page after a step (VIEW).
type addressStep struct {
	Address     string `json:"address"`
	RawAddress  string `json:"raw_address"`
	Entries     int    `json:"entries"`
	Tab         string `json:"tab"`
	InProject   bool   `json:"in_project"`
	Project     string `json:"project"`
	Details     bool   `json:"details"`
	DetailsText string `json:"details_text"`
	Edit        bool   `json:"edit"`
	Toast       string `json:"toast"`
}

func TestDashboardAddresses_InBrowser(t *testing.T) {
	chrome, node := browserTools(t)
	// A registry of this test's own: the roster is asserted on.
	t.Setenv(multiui.EnvRoot, t.TempDir())
	own := sessionProject(t, "addr-own", "addr-own-task")
	beta := sessionProject(t, "addr-beta", "addr-beta-task")
	gamma := sessionProject(t, "addr-gamma", "addr-gamma-task")

	// Configured before the listener starts: requests from Chrome carry no
	// happens-before edge the race detector can see.
	srv := New(own, 0, "")
	srv.Projects = []string{beta, gamma}
	srv.RPS, srv.Burst = 100000, 100000
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	project := func(dir, task string) map[string]string {
		return map[string]string{"path": dir, "name": filepath.Base(dir), "task": task}
	}
	raw, err := json.Marshal(map[string]any{
		"beta":  project(beta, "addr-beta-task"),
		"gamma": project(gamma, "addr-gamma-task"),
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(t.TempDir(), "address.json")
	if err := os.WriteFile(cfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Bounded: a Chrome that stalls must fail this test, not eat the suite.
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	stdout, err := exec.CommandContext(ctx, node, mustAbs(t, "testdata/address_browser.js"), chrome, ts.URL, cfg).Output()
	if testing.Verbose() {
		t.Logf("driver output:\n%s", stdout)
	}
	var got map[string]json.RawMessage
	if jerr := json.Unmarshal(stdout, &got); jerr != nil {
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("driving the browser failed: %v / %v\nstdout:\n%s\nstderr:\n%s", err, jerr, stdout, stderr)
	}
	if e, ok := got["error"]; ok {
		t.Fatalf("the driver failed: %s", e)
	}
	var errs []string
	_ = json.Unmarshal(got["errors"], &errs)
	if len(errs) != 0 {
		t.Errorf("the page logged errors:\n  %s", strings.Join(errs, "\n  "))
	}
	step := func(name string) addressStep {
		t.Helper()
		var s addressStep
		if err := json.Unmarshal(got[name], &s); err != nil {
			t.Fatalf("step %q: %v (%s)", name, err, got[name])
		}
		return s
	}

	betaName, gammaName := filepath.Base(beta), filepath.Base(gamma)
	at := func(tab string) string { return "/?project=" + beta + "&tab=" + tab }
	want := []struct {
		name, tab, project, address string
		entries                     int
	}{
		{"landing", "projects", "", "/", 1},
		{"open beta", "overview", betaName, "/?project=" + beta, 2},
		{"tasks", "tasks", betaName, at("tasks"), 3},
		{"details", "tasks", betaName, at("tasks") + "&task=1", 4},
		// Escape closed the details by going back over their entry: the
		// address is the Tasks', and no entry was added for the closing.
		{"escape", "tasks", betaName, at("tasks"), 4},
		// Settings replaces the details' entry that Escape stepped back from.
		{"settings", "settings", betaName, at("settings"), 4},
		{"back 1", "tasks", betaName, at("tasks"), 4},
		{"back 2", "overview", betaName, "/?project=" + beta, 4},
		{"back 3", "projects", "", "/", 4},
		{"forward 1", "overview", betaName, "/?project=" + beta, 4},
		{"forward 2", "tasks", betaName, at("tasks"), 4},
		{"reload", "tasks", betaName, at("tasks"), 4},
		{"edit open", "tasks", betaName, at("tasks"), 4},
		{"back over the dialog", "overview", betaName, "/?project=" + beta, 4},
		{"task link", "tasks", gammaName, "/?project=" + gamma + "&tab=tasks&task=1", 0},
		{"task link closed", "tasks", gammaName, "/?project=" + gamma + "&tab=tasks", 0},
		{"unknown project", "projects", "", "/", 0},
		{"unknown tab", "overview", betaName, "/?project=" + beta, 0},
	}
	// A tab's history starts with the page it was opened on (about:blank),
	// so entries are counted from the landing page's.
	base := step("landing").Entries - 1
	for _, w := range want {
		s := step(w.name)
		s.Entries -= base
		if s.Tab != w.tab || s.InProject != (w.project != "") || (w.project != "" && s.Project != w.project) {
			t.Errorf("%s: on %q of %q (in a project %v); want %q of %q", w.name, s.Tab, s.Project, s.InProject, w.tab, w.project)
		}
		if s.Address != w.address {
			t.Errorf("%s: the address reads %q; want %q", w.name, s.Address, w.address)
		}
		// The steps from a fresh page share the tab with what came before, so
		// only the walk's own entries are counted.
		if w.entries != 0 && s.Entries != w.entries {
			t.Errorf("%s: the history holds %d entries; want %d — one per press, none for a closing", w.name, s.Entries, w.entries)
		}
	}

	// The project's name on its card is a link to its view: a plain click
	// opens it in place, and Ctrl+click leaves it to the browser — a tab of
	// its own, at the project's address.
	var cardLink string
	_ = json.Unmarshal(got["card_link"], &cardLink)
	if want := ts.URL + "/?project=" + beta; cardLink != want {
		t.Errorf("beta's card links to %q; want %q", cardLink, want)
	}
	var ctrl struct {
		addressStep
		Tabs []string `json:"tabs"`
	}
	if err := json.Unmarshal(got["ctrl_click"], &ctrl); err != nil {
		t.Fatalf("ctrl_click: %v", err)
	}
	if ctrl.Tab != "projects" || ctrl.Address != "/" {
		t.Errorf("after Ctrl+click on beta's card this tab is on %q at %q; want it left on the list", ctrl.Tab, ctrl.Address)
	}
	newTab := false
	for _, u := range ctrl.Tabs {
		newTab = newTab || u == cardLink
	}
	if !newTab {
		t.Errorf("Ctrl+click on beta's card opened no tab at %s; the browser's tabs: %v", cardLink, ctrl.Tabs)
	}
	var plain struct {
		SamePage bool `json:"same_page"`
	}
	_ = json.Unmarshal(got["open beta"], &plain)
	if !plain.SamePage {
		t.Error("a plain click on beta's card loaded a new page; want the project opened in place")
	}

	// The path's slashes stay readable in the address the page writes.
	if s := step("tasks"); !strings.Contains(s.RawAddress, "project="+beta+"&") {
		t.Errorf("the address is written %q; want the project's path with its slashes as they are", s.RawAddress)
	}
	if s := step("details"); !s.Details || !strings.Contains(s.DetailsText, "addr-beta-task") {
		t.Errorf("pressing beta's task: details shown %v, reading %.80q; want its details", s.Details, s.DetailsText)
	}
	if s := step("escape"); s.Details {
		t.Error("Escape left the task's details open")
	}
	if s := step("edit open"); !s.Edit {
		t.Fatal("the task's Edit button opened no dialog")
	}
	if s := step("back over the dialog"); s.Edit {
		t.Error("Back left the edit dialog open over the view it went back to: it would save into that view's project")
	}
	if s := step("task link"); !s.Details || !strings.Contains(s.DetailsText, "addr-gamma-task") {
		t.Errorf("a link to gamma's task 1: details shown %v, reading %.80q; want gamma's task", s.Details, s.DetailsText)
	}
	if s := step("unknown project"); !strings.Contains(s.Toast, "not in your list") {
		t.Errorf("a link to a project the list does not hold said %q; want it to say so", s.Toast)
	}
}
