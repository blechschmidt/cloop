package state

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/pm"
)

// Task 20559: "expose thinking" is switched from the dashboard while a run
// saves its tasks every few seconds. The run has to see the switch, and none of
// its saves may put back what it read before it: that would go on showing a
// project's thinking after somebody turned it off.
func TestSetExposeThinkingReachesARunningProcess(t *testing.T) {
	dir := statedbtest.Dir(t)
	run, err := Init(dir, "goal", 0)
	if err != nil {
		t.Fatal(err)
	}
	if run.ExposeThinking {
		t.Error("a new project exposes its agent's thinking: it is opt-in")
	}
	run.Plan = &pm.Plan{Goal: "goal", Tasks: []*pm.Task{{ID: 1, Title: "t", Status: pm.TaskInProgress}}}
	if err := run.Save(); err != nil {
		t.Fatal(err)
	}

	if err := SetExposeThinking(dir, true); err != nil {
		t.Fatal(err)
	}
	run.SyncFromDisk()
	if !run.ExposeThinking {
		t.Fatal("the running process did not pick up the option")
	}

	// Switched off while the run holds the old copy.
	if err := SetExposeThinking(dir, false); err != nil {
		t.Fatal(err)
	}
	run.Plan.Tasks[0].Status = pm.TaskDone
	if err := run.Save(); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.ExposeThinking || got.Plan.Tasks[0].Status != pm.TaskDone {
		t.Errorf("after the run's save: exposed %v, task %s", got.ExposeThinking, got.Plan.Tasks[0].Status)
	}

	// And a save by whoever set it in memory only does not switch it on: the
	// option has one writer.
	got.ExposeThinking = true
	if err := got.Save(); err != nil {
		t.Fatal(err)
	}
	if again, err := Load(dir); err != nil || again.ExposeThinking {
		t.Errorf("a state save switched the option on (%v)", err)
	}
}

func TestSetExposeThinkingNeedsAProject(t *testing.T) {
	dir := t.TempDir()
	if err := SetExposeThinking(dir, true); err == nil {
		t.Error("the option was stored where there is no project")
	}
	if _, err := os.Stat(filepath.Join(dir, ".cloop")); err == nil {
		t.Error("asking left a project behind")
	}
}

// A run on an isolating executor is seeded through the legacy state.json
// decoder. What it says of the option is stored either way: a workspace that
// served an earlier run must not go on exposing what the project no longer
// does.
func TestLegacyStateCarriesExposeThinking(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		want        bool
	}{
		{"on", `"expose_thinking":true,`, true},
		{"off", ``, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := tempDir(t)
			if err := os.MkdirAll(filepath.Join(dir, ".cloop"), 0o755); err != nil {
				t.Fatal(err)
			}
			legacy := `{"goal":"g","pm_mode":true,` + tc.field + `
			  "plan":{"goal":"g","tasks":[{"id":1,"title":"t","status":"pending"}]}}`
			if err := os.WriteFile(StatePath(dir), []byte(legacy), 0o644); err != nil {
				t.Fatal(err)
			}
			s, err := Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			if s.ExposeThinking != tc.want {
				t.Fatalf("seeded option = %v, want %v", s.ExposeThinking, tc.want)
			}
		})
	}
}
