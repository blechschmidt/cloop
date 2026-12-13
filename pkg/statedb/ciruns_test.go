package statedb

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/pm"
)

// TestReserveCIRun_CountsTheSessionsRuns: a session starts at most its limit
// of runs, counted in the transaction that records each, so requests that
// arrive together never start more.
func TestReserveCIRun_CountsTheSessionsRuns(t *testing.T) {
	db := openTestDB(t)
	run := func(id, session string) CIRunRow {
		return CIRunRow{ID: id, SessionID: session, RuleID: "r", Project: "/srv/app"}
	}
	for _, id := range []string{"a", "b"} {
		if err := db.ReserveCIRun(run(id, "s1"), 2); err != nil {
			t.Fatalf("run %s: %v", id, err)
		}
	}
	if err := db.ReserveCIRun(run("c", "s1"), 2); !errors.Is(err, ErrCIRunsSpent) {
		t.Fatalf("a third run of a session that may start two = %v, want ErrCIRunsSpent", err)
	}
	if err := db.ReserveCIRun(run("d", "s2"), 2); err != nil {
		t.Fatalf("another session's run: %v", err)
	}
	if err := db.ReserveCIRun(run("a", "s3"), 0); err == nil {
		t.Fatal("a run id was recorded twice")
	}

	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		passed int
	)
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := db.ReserveCIRun(run(fmt.Sprintf("burst-%d", i), "s4"), 3); err == nil {
				mu.Lock()
				passed++
				mu.Unlock()
			} else if !errors.Is(err, ErrCIRunsSpent) {
				t.Errorf("burst %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
	if passed != 3 {
		t.Fatalf("%d of 12 concurrent runs of a session that may start three were recorded", passed)
	}
}

// TestPruneCIRuns_NeverCutsAYoungRunShort: only runs older than the cut-off
// go, and of those the newest keep stay.
func TestPruneCIRuns_NeverCutsAYoungRunShort(t *testing.T) {
	db := openTestDB(t)
	now := time.Now().UTC()
	for i, age := range []time.Duration{72 * time.Hour, 48 * time.Hour, 30 * time.Hour, time.Hour, 0} {
		row := CIRunRow{ID: fmt.Sprintf("run-%d", i), SessionID: "s", RuleID: "r", Project: "/srv/app",
			CreatedAt: now.Add(-age)}
		if err := db.ReserveCIRun(row, 0); err != nil {
			t.Fatal(err)
		}
	}
	cutoff := now.Add(-24 * time.Hour)
	// The newest four stay, two of them older than the cut-off.
	if n, err := db.PruneCIRuns(cutoff, 4); err != nil || n != 1 {
		t.Fatalf("pruning past the newest four = %d, %v; want 1", n, err)
	}
	if n, err := db.PruneCIRuns(cutoff, 0); err != nil || n != 2 {
		t.Fatalf("pruning all old runs = %d, %v; want 2", n, err)
	}
	rows, err := db.ListCIRuns(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].ID != "run-4" || rows[1].ID != "run-3" {
		t.Fatalf("left %+v", rows)
	}
	// However few it keeps, a young run stays.
	if n, err := db.PruneCIRuns(cutoff, 0); err != nil || n != 0 {
		t.Fatalf("pruning young runs = %d, %v", n, err)
	}
}

// TestPipelineTask_IsOnlyItsRunsTask: a pipeline's task is read back, and set
// aside, only as the task of the run that added it — not as another run's, and
// not when a person's task took its id.
func TestPipelineTask_IsOnlyItsRunsTask(t *testing.T) {
	db := openTestDB(t)
	added, err := db.AddPipelineTask(PipelineTask{RunID: "run-1", Title: "Review abc", Pipeline: "acme/tool@main",
		RunURL: "https://github.com/acme/tool/actions/runs/77", Rule: "deploys"}, "ci")
	if err != nil {
		t.Fatal(err)
	}
	got, err := db.LoadTask(added.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !IsPipelineTaskOf(got, "run-1") || IsPipelineTaskOf(got, "run-2") || IsPipelineTaskOf(got, "") {
		t.Fatalf("the task is read back as the wrong run's: %+v", got.Annotations)
	}
	// A person's task, tagged ci and saying the same in its description,
	// is nobody's pipeline task.
	person := &pm.Task{ID: added.ID + 1, Title: "mine", Description: "[ci run run-1]", Status: pm.TaskPending,
		Tags: []string{"ci"}}
	pm.AddAnnotation(person, "dana@example.com", "[ci run run-1]")
	if err := db.UpsertTask(person); err != nil {
		t.Fatal(err)
	}
	if IsPipelineTaskOf(person, "run-1") {
		t.Fatal("a person's task was read back as a pipeline's")
	}
	if ok, err := db.SkipPendingPipelineTask(person.ID, "run-1", "refused"); err != nil || ok {
		t.Fatalf("setting aside a person's task = %v, %v", ok, err)
	}
	if ok, err := db.SkipPendingPipelineTask(added.ID, "run-2", "refused"); err != nil || ok {
		t.Fatalf("setting aside another run's task = %v, %v", ok, err)
	}
	if ok, err := db.SkipPendingPipelineTask(added.ID, "run-1", "refused: reserved"); err != nil || !ok {
		t.Fatalf("setting aside the run's task = %v, %v", ok, err)
	}
	got, err = db.LoadTask(added.ID)
	if err != nil || got.Status != pm.TaskSkipped || got.Result != "refused: reserved" {
		t.Fatalf("the task after it was set aside = %+v, %v", got, err)
	}
	// Only a pending task is set aside.
	if ok, err := db.SkipPendingPipelineTask(added.ID, "run-1", "again"); err != nil || ok {
		t.Fatalf("setting aside a task no longer pending = %v, %v", ok, err)
	}
	if again, _ := db.LoadTask(person.ID); again.Status != pm.TaskPending {
		t.Fatalf("the person's task = %s", again.Status)
	}
}
