package ui

// Browser gate for the Schedules section (Task 20546). See
// testdata/schedules_browser.js for what it drives and why a browser. Skips
// when Chrome or node is missing, like the others; schedules_api_test.go holds
// the hub's side.

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/requirements"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

type schedulesBrowserResults struct {
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
	FetchedOnBoot   bool     `json:"fetched_on_boot"`
	FetchedOnOpen   bool     `json:"fetched_on_open"`
	Empty           string   `json:"empty"`
	FocusInDialog   bool     `json:"focus_in_dialog"`
	Presets         []string `json:"presets"`
	PresetPreview   string   `json:"preset_preview"`
	PreviewTimes    int      `json:"preview_times"`
	EditedPreview   string   `json:"edited_preview"`
	FloorError      string   `json:"floor_error"`
	SaveError       string   `json:"save_error"`
	Card            string   `json:"card"`
	CardZone        string   `json:"card_zone"`
	RunToast        string   `json:"run_toast"`
	Badge           string   `json:"badge"`
	FocusedCard     bool     `json:"focused_card"`
	SectionReopened bool     `json:"section_reopened"`
	History         string   `json:"history"`
	Paused          string   `json:"paused"`
	PushedPause     string   `json:"pushed_pause"`
	ReadsWhileQuiet int      `json:"reads_while_quiet"`
	PhoneOverflow   float64  `json:"phone_overflow"`
	PhoneSaveOnTop  bool     `json:"phone_save_on_top"`
	AfterDelete     string   `json:"after_delete"`
}

func TestSchedules_InBrowser(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("no Chrome/Chromium installed; cannot press the buttons a user sees")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; cannot drive the browser")
	}
	// A registry of its own: a single-project hub whose schedules are the
	// ones read back below.
	t.Setenv(multiui.EnvRoot, t.TempDir())
	dir := setupProjectDir(t, "schedules in a browser", []*pm.Task{
		{ID: 1, Title: "Write the design doc", Status: pm.TaskPending, Priority: 1},
	})
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AsProject().AddRequirement(requirements.Requirement{Title: "Dependencies have no known vulnerabilities",
		Priority: requirements.PriorityMust, Status: requirements.StatusApproved}, "test"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	// What a run started for a fired schedule runs: nothing, at once. Never
	// this test binary, which would run the suite again.
	stub := filepath.Join(t.TempDir(), "cloop-run-stub")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	srv := New(dir, 0, "")
	srv.SelfExe = stub
	srv.RPS, srv.Burst = 10000, 10000
	ts := newTestServerFor(t, srv)

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	args := []string{mustAbs(t, "testdata/schedules_browser.js"), chrome, ts.URL}
	if shots := os.Getenv("CLOOP_SCHEDULES_SHOTS"); shots != "" {
		args = append(args, shots)
	}
	out, err := exec.CommandContext(ctx, node, args...).Output()
	var got schedulesBrowserResults
	if jerr := json.Unmarshal(out, &got); jerr != nil {
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("driving the browser failed: %v / %v\nstdout:\n%s\nstderr:\n%s", err, jerr, out, stderr)
	}
	if got.Error != nil {
		t.Fatalf("the driver reported an error: %s\nraw:\n%s", got.Error.Message, out)
	}
	if got.AfterDelete == "" {
		t.Fatalf("a scenario did not run:\n%s", out)
	}

	t.Run("the section is fetched when it is opened, not before", func(t *testing.T) {
		if got.FetchedOnBoot || !got.FetchedOnOpen {
			t.Errorf("schedules.js fetched on boot %v, on opening the section %v", got.FetchedOnBoot, got.FetchedOnOpen)
		}
		if !strings.Contains(got.Empty, "No schedules yet") {
			t.Errorf("the empty section says %q", got.Empty)
		}
	})

	t.Run("the dialog offers the presets and previews what the hub would fire", func(t *testing.T) {
		if !got.FocusInDialog {
			t.Error("focus did not move into the dialog")
		}
		want := []string{"Security scan", "Patch management", "Automated update deployment"}
		if strings.Join(got.Presets, "|") != strings.Join(want, "|") {
			t.Errorf("presets = %v, want %v", got.Presets, want)
		}
		if !strings.HasPrefix(got.PresetPreview, "every Monday at 03:00 ") || got.PreviewTimes != 5 {
			t.Errorf("the preset's preview = %q with %d times", got.PresetPreview, got.PreviewTimes)
		}
		if got.EditedPreview != "every Monday at 09:00 Europe/Berlin" {
			t.Errorf("the edited preview = %q", got.EditedPreview)
		}
		if !strings.Contains(got.FloorError, "more often than the floor") || !strings.Contains(got.SaveError, "more often than the floor") {
			t.Errorf("an expression past the floor: preview %q, save %q", got.FloorError, got.SaveError)
		}
	})

	cp, err := srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	abs, _ := filepath.Abs(dir)

	t.Run("a saved schedule is listed with its next firing in both zones", func(t *testing.T) {
		if !strings.Contains(got.Card, "Security scan") || !strings.Contains(got.Card, "your time") ||
			!strings.Contains(got.CardZone, "in Europe/Berlin") {
			t.Errorf("the card = %q / %q", got.Card, got.CardZone)
		}
	})

	t.Run("run now creates the task, whose badge opens its schedule", func(t *testing.T) {
		if !strings.HasPrefix(got.RunToast, "Created task #2") {
			t.Errorf("run now toasted %q", got.RunToast)
		}
		if got.Badge != "⏱ schedule" || !got.FocusedCard || !got.SectionReopened {
			t.Errorf("the badge %q opened the section %v on its card %v", got.Badge, got.SectionReopened, got.FocusedCard)
		}
		if !strings.Contains(got.History, "Created task #2") || !strings.Contains(got.History, "run now, acting for") {
			t.Errorf("history = %q", got.History)
		}
	})

	t.Run("pause, and a change made elsewhere arrives by push alone", func(t *testing.T) {
		if !strings.Contains(got.Paused, "Paused") || !strings.Contains(got.PushedPause, "On") {
			t.Errorf("paused card %q; after a change made elsewhere %q", got.Paused, got.PushedPause)
		}
		if got.ReadsWhileQuiet != 0 {
			t.Errorf("the section read its list %d times while nothing changed: it polls", got.ReadsWhileQuiet)
		}
	})

	t.Run("on a phone the dialog fits and Save can be pressed", func(t *testing.T) {
		if got.PhoneOverflow > 1 || !got.PhoneSaveOnTop {
			t.Errorf("at 360px the page overflows %.0fpx; Save on top %v", got.PhoneOverflow, got.PhoneSaveOnTop)
		}
	})

	t.Run("delete takes it off the list and the hub", func(t *testing.T) {
		if !strings.Contains(got.AfterDelete, "No schedules yet") {
			t.Errorf("after the delete the section says %q", got.AfterDelete)
		}
		if list, err := cp.Schedules(abs); err != nil || len(list) != 0 {
			t.Errorf("the hub still has %v (%v)", list, err)
		}
		st, err := state.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		if task := st.Plan.TaskByID(2); task == nil || task.ScheduleID == "" || len(task.Requirements) != 1 {
			t.Errorf("the task run now created = %+v, want it from the schedule, implementing R-1", task)
		}
	})
}
