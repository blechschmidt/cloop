package cmd

// `cloop schedule` (Task 20546): on the project in the current directory, and
// on a project on a hub with single sign-on, where the hub decides who may do
// what; and the definitions refused here, with the hub's own parser, before
// anything is sent.

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/ssohubtest"
	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/hubclient"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/state"
)

// runScheduleCLI runs `cloop schedule <args>` through the root command, its
// flags reset before and after.
func runScheduleCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	resetFlags(scheduleCmd)
	t.Cleanup(func() { resetFlags(scheduleCmd) })
	var out bytes.Buffer
	rootCmd.SetArgs(append([]string{"schedule"}, args...))
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	defer func() {
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, err := rootCmd.ExecuteContextC(ctx)
	return out.String(), err
}

// localScheduleProject makes a project in a directory of its own, with a
// registry of its own, and changes into it.
func localScheduleProject(t *testing.T) string {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	for _, k := range []string{"CLOOP_HUB_URL", "CLOOP_API_TOKEN", "CLOOP_SECRET_KEY"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	dir := t.TempDir()
	statedbtest.SeedDir(t, dir)
	if _, err := state.Init(dir, "a project with schedules", 0); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	abs, _ := filepath.Abs(dir)
	return abs
}

func decodeSchedule(t *testing.T, out string) hubclient.Schedule {
	t.Helper()
	var s hubclient.Schedule
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &s); err != nil {
		t.Fatalf("not a schedule: %q: %v", out, err)
	}
	return s
}

// The whole round on the project in this directory.
func TestScheduleCLIOnTheLocalProject(t *testing.T) {
	project := localScheduleProject(t)

	out, err := runScheduleCLI(t, "add", "--preset", "patch-management", "--tz", "Europe/Berlin", "--json")
	if err != nil {
		t.Fatalf("add a preset: %v\n%s", err, out)
	}
	patch := decodeSchedule(t, out)
	if patch.Name != "Patch management" || patch.Describe != "every Tuesday at 04:00 Europe/Berlin" ||
		patch.Owner != schedule.LocalOwner || !patch.Enabled || len(patch.Next) != 5 ||
		!strings.Contains(patch.Template.Description, "pull request") {
		t.Fatalf("the patch management preset = %+v", patch)
	}
	out, err = runScheduleCLI(t, "add", "--preset", "update-deployment", "--tz", "UTC", "--json")
	if err != nil {
		t.Fatalf("add the deployment preset: %v\n%s", err, out)
	}
	if dep := decodeSchedule(t, out); dep.Enabled || !dep.Template.HumanGate || !dep.Template.GateBefore {
		t.Fatalf("the update deployment is off, behind a review gate: %+v", dep)
	}
	out, err = runScheduleCLI(t, "add", "Nightly tests", "--cron", "0 2 * * *", "--tz", "UTC",
		"--title", "Run the full test suite", "--tag", "ci,nightly", "--overlap", "queue_one")
	if err != nil || !strings.Contains(out, `Added schedule "Nightly tests"`) || !strings.Contains(out, "every day at 02:00 UTC") {
		t.Fatalf("add = %v\n%s", err, out)
	}

	// Refused here, with the hub's parser.
	for _, bad := range []struct {
		args []string
		says string
	}{
		{[]string{"add", "Spam", "--cron", "* * * * *", "--tz", "UTC"}, "more often than the floor"},
		{[]string{"add", "Mars", "--cron", "0 9 * * 1", "--tz", "Mars/Olympus"}, "not a time zone"},
		{[]string{"add", "Never", "--cron", "0 0 30 2 *", "--tz", "UTC"}, "can never fire"},
		{[]string{"add", "--cron", "0 9 * * 1", "--tz", "UTC"}, "needs a name"},
		{[]string{"add", "x", "--cron", "0 9 * * 1", "--review", "sometimes"}, "--review is none, before or only"},
		{[]string{"add", "--preset", "nope"}, "no preset"},
		{[]string{"add", "Nightly tests", "--cron", "0 3 * * *", "--tz", "UTC"}, "has that name"},
	} {
		if out, err := runScheduleCLI(t, bad.args...); err == nil || !strings.Contains(err.Error(), bad.says) {
			t.Errorf("schedule %v = %v (%s), want a refusal saying %q", bad.args, err, out, bad.says)
		}
	}

	out, err = runScheduleCLI(t, "list")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, want := range []string{"Automated update deployment", "paused", "Nightly tests", "every day at 02:00 UTC",
		"Patch management", "every Tuesday at 04:00 Europe/Berlin"} {
		if !strings.Contains(out, want) {
			t.Errorf("list does not say %q:\n%s", want, out)
		}
	}

	// Edit: only what the flags name changes.
	out, err = runScheduleCLI(t, "edit", "nightly tests", "--cron", "30 1 * * 1-5", "--json")
	if err != nil {
		t.Fatalf("edit: %v\n%s", err, out)
	}
	edited := decodeSchedule(t, out)
	if edited.Cron != "30 1 * * 1-5" || edited.Template.Title != "Run the full test suite" || edited.Overlap != schedule.OverlapQueueOne ||
		len(edited.Template.Tags) != 2 {
		t.Fatalf("edited = %+v", edited)
	}
	if _, err := runScheduleCLI(t, "edit", "Nightly tests", "--cron", "*/2 * * * *"); err == nil ||
		!strings.Contains(err.Error(), "floor") {
		t.Errorf("an edit past the floor = %v", err)
	}
	if out, err := runScheduleCLI(t, "pause", "Nightly tests"); err != nil || !strings.Contains(out, "Paused") {
		t.Fatalf("pause: %v %s", err, out)
	}
	if out, err := runScheduleCLI(t, "resume", "Nightly tests"); err != nil || !strings.Contains(out, "Resumed") {
		t.Fatalf("resume: %v %s", err, out)
	}

	// Run now: the task is in the project, the run waits for the hub.
	out, err = runScheduleCLI(t, "run", "Nightly tests", "--json")
	if err != nil {
		t.Fatalf("run: %v\n%s", err, out)
	}
	var r hubclient.ScheduleRun
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.TaskID < 1 || r.Run != string(schedule.RunDue) ||
		r.Firing.RequestedBy != schedule.LocalOwner {
		t.Fatalf("run = %q (%v)", out, err)
	}
	ps, err := state.Load(project)
	if err != nil {
		t.Fatal(err)
	}
	if task := ps.Plan.TaskByID(r.TaskID); task == nil || task.Title != "Run the full test suite" || task.ScheduleID != edited.ID {
		t.Fatalf("the task run now created = %+v", task)
	}
	out, err = runScheduleCLI(t, "history", edited.ID)
	if err != nil || !strings.Contains(out, "run now, acting for local") || !strings.Contains(out, "created") {
		t.Fatalf("history: %v\n%s", err, out)
	}
	if out, err := runScheduleCLI(t, "show", "Nightly tests"); err != nil || !strings.Contains(out, "Acts for:  local") ||
		!strings.Contains(out, "Last:") {
		t.Fatalf("show: %v\n%s", err, out)
	}
	if out, err := runScheduleCLI(t, "rm", "Patch management"); err != nil || !strings.Contains(out, "Deleted") {
		t.Fatalf("rm: %v %s", err, out)
	}
	if _, err := runScheduleCLI(t, "show", "Patch management"); err == nil || !strings.Contains(err.Error(), "no schedule") {
		t.Errorf("a deleted schedule = %v", err)
	}
}

// A directory with no project is said to be one.
func TestScheduleCLINeedsAProject(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	if _, err := runScheduleCLI(t, "list"); err == nil || !strings.Contains(err.Error(), "no cloop project") {
		t.Fatalf("list outside a project = %v", err)
	}
	if _, err := runScheduleCLI(t, "list", "--hub-dir", "/x", "--project", "p"); err == nil ||
		!strings.Contains(err.Error(), "--hub-dir is for a project on this machine") {
		t.Fatalf("--hub-dir with --project = %v", err)
	}
}

// On a hub: a maintainer adds and changes schedules, a viewer lists and is
// refused a change, another maintainer is refused an edit of someone else's
// schedule until they take it over, and a definition this machine refuses is
// never sent.
func TestScheduleCLIOnAHub(t *testing.T) {
	w := newRemoteWorld(t)
	w.as(t, alexEmail, ssohubtest.GroupMaintainers)
	out, err := runScheduleCLI(t, "add", "Nightly scan", "--project", "0", "--cron", "0 2 * * *", "--tz", "UTC",
		"--title", "Scan the dependencies", "--json")
	if err != nil {
		t.Fatalf("alex adds: %v\n%s", err, out)
	}
	s := decodeSchedule(t, out)
	if s.Owner != alexEmail || !s.Yours || s.Describe != "every day at 02:00 UTC" {
		t.Fatalf("created = %+v", s)
	}
	out, err = runScheduleCLI(t, "list", "--project", "0", "--json")
	if err != nil {
		t.Fatalf("list: %v\n%s", err, out)
	}
	var list hubclient.ScheduleList
	if err := json.Unmarshal([]byte(out), &list); err != nil || len(list.Schedules) != 1 || !list.CanManage || len(list.Presets) != 3 {
		t.Fatalf("list = %q (%v)", out, err)
	}

	// A definition this machine refuses is never sent: the hub named here
	// does not exist, and the refusal is the parser's.
	if _, err := runScheduleCLI(t, "add", "Spam", "--hub", "https://nowhere.invalid", "--project", "0",
		"--cron", "* * * * *", "--tz", "UTC"); err == nil || !strings.Contains(err.Error(), "floor") {
		t.Errorf("a refused definition was not refused here: %v", err)
	}

	// A viewer may look, and not change.
	w.as(t, vicEmail, ssohubtest.GroupViewers)
	if out, err := runScheduleCLI(t, "list", "--project", "0"); err != nil || !strings.Contains(out, "Nightly scan") {
		t.Fatalf("vic lists: %v\n%s", err, out)
	}
	if _, err := runScheduleCLI(t, "pause", "Nightly scan", "--project", "0"); err == nil {
		t.Error("a viewer paused a schedule")
	}
	if _, err := runScheduleCLI(t, "add", "Vic's", "--project", "0", "--cron", "0 4 * * *", "--tz", "UTC"); err == nil {
		t.Error("a viewer added a schedule")
	}

	// Another maintainer: an edit of alex's schedule needs --take-over.
	w.as(t, "max@example.com", ssohubtest.GroupMaintainers)
	_, err = runScheduleCLI(t, "edit", "Nightly scan", "--project", "0", "--cron", "0 3 * * *")
	if err == nil || !strings.Contains(err.Error(), "--take-over") || !strings.Contains(err.Error(), alexEmail) {
		t.Fatalf("max's edit of alex's schedule = %v", err)
	}
	out, err = runScheduleCLI(t, "edit", "Nightly scan", "--project", "0", "--cron", "0 3 * * *", "--take-over")
	if err != nil || !strings.Contains(out, "It is yours now") {
		t.Fatalf("max takes it over: %v\n%s", err, out)
	}
	// Pausing acts for nobody; the history reads.
	if out, err := runScheduleCLI(t, "pause", "Nightly scan", "--project", "0"); err != nil || !strings.Contains(out, "Paused") {
		t.Fatalf("pause: %v %s", err, out)
	}
	if out, err := runScheduleCLI(t, "history", "Nightly scan", "--project", "0"); err != nil || !strings.Contains(out, "not fired yet") {
		t.Fatalf("history: %v %s", err, out)
	}
	if out, err := runScheduleCLI(t, "rm", "Nightly scan", "--project", "0"); err != nil || !strings.Contains(out, "Deleted") {
		t.Fatalf("rm: %v %s", err, out)
	}
}
