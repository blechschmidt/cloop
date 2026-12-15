package ui

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestDashboard_ReopenedTaskDetailsSayItIsQueued runs the shipped bundle and
// opens the details of two tasks whose recorded summary is Claude Code's
// Fable-limit message (Task 20555). One the hub reopened is pending and queued
// again, and its details say so; one still filed as done is an open finding,
// and its details still ask for a verdict.
func TestDashboard_ReopenedTaskDetailsSayItIsQueued(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; cannot drive the bundle")
	}
	dir := t.TempDir()
	bundle := filepath.Join(dir, "bundle.js")
	if err := os.WriteFile(bundle, []byte(loadAssets().bundle), 0o644); err != nil {
		t.Fatal(err)
	}
	shim, _ := filepath.Abs("testdata/domshim.js")
	scenarios, _ := filepath.Abs("testdata/reopened_details_scenarios.js")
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
	var results map[string]struct {
		HTML  string `json:"html"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(out, &results); err != nil {
		t.Fatalf("scenario output is not JSON: %v\n%s", err, out)
	}

	reopened := results["reopened"]
	if reopened.Error != "" {
		t.Fatalf("the reopened scenario threw:\n%s", reopened.Error)
	}
	for _, want := range []struct{ needle, why string }{
		{"<h3>Reopened</h3>", "a reopened task's details must say it was reopened"},
		{"model limit", "the class must be rendered in words"},
		{"It is pending again, and the next run starts it.", "the details must say it is queued"},
		{"Switch to another model to continue.", "the harness's own words must be quoted"},
	} {
		if !strings.Contains(reopened.HTML, want.needle) {
			t.Errorf("reopened task's details missing %q — %s:\n%s", want.needle, want.why, reopened.HTML)
		}
	}
	for _, unwanted := range []string{"This task never ran", "Reopen it to run the work"} {
		if strings.Contains(reopened.HTML, unwanted) {
			t.Errorf("a task already reopened is told %q:\n%s", unwanted, reopened.HTML)
		}
	}

	open := results["open"]
	if open.Error != "" {
		t.Fatalf("the open-finding scenario threw:\n%s", open.Error)
	}
	if !strings.Contains(open.HTML, "This task never ran") || !strings.Contains(open.HTML, "Reopen it to run the work") {
		t.Errorf("a task still filed as done on a refusal lost its finding:\n%s", open.HTML)
	}
}
