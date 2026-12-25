package ui

// A task added while a run works on a device goes after everything the
// dashboard shows (Task 57), which for a project whose run planned its own tasks
// is a plan the hub's copy does not hold.

import (
	"maps"
	"testing"

	"github.com/blechschmidt/cloop/pkg/executor/projectseed"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/state"
)

func TestATaskAddedBesideADevicesPlanGoesAfterIt(t *testing.T) {
	dir := setupProjectDir(t, "Build an attested enclave and a client for it", nil)
	srv := New(dir, 0, "")
	ts := newTestServerFor(t, srv)
	ex := reportingExec{stubExec: stubExec{id: "edge-1"}, doc: planReport(t)}
	rememberSeededDispatch(ex, "h-numbers", projectseed.Provenance{ExecutorID: ex.id})
	t.Cleanup(func() { takeSeededDispatch(ex, "h-numbers") })
	srv.trackRun(dir, ex, "h-numbers")
	if n := len(tasksFrom(t, apiGET(t, ts, "/api/state"))); n != 3 {
		t.Fatalf("the dashboard shows %d tasks, want the device's 3", n)
	}

	body := apiPOST(t, ts, "/api/task/add", map[string]any{"title": "A wish of the owner's", "description": "added while it runs"})
	if body["ok"] != true {
		t.Fatalf("add a task = %v", body)
	}
	st, err := state.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Plan.Tasks) != 1 || st.Plan.Tasks[0].ID != 4 || st.Plan.Tasks[0].Priority != 4 {
		t.Fatalf("the hub's plan = %+v, want the one task as #4 at priority 4", st.Plan.Tasks)
	}
	// Nobody's number has moved: the device's tasks keep the ones it knows
	// them by, and the new one follows them.
	shown := func() map[int]string {
		got := map[int]string{}
		for _, raw := range tasksFrom(t, apiGET(t, ts, "/api/state")) {
			task, _ := raw.(map[string]interface{})
			got[int(task["id"].(float64))] = task["title"].(string)
		}
		return got
	}
	want := map[int]string{1: "Pin down the enclave protocol", 2: "Set up the Cargo workspace",
		3: "Implement the attested key exchange", 4: "A wish of the owner's"}
	if got := shown(); !maps.Equal(got, want) {
		t.Errorf("the dashboard shows %v, want %v", got, want)
	}

	// Said otherwise, it is as said. And the other ways to add one, which are
	// other people's code: a suggestion taken, a task split.
	apiPOST(t, ts, "/api/task/add", map[string]any{"title": "Urgent", "priority": 1})
	if st, err = state.Load(dir); err != nil {
		t.Fatal(err)
	}
	if last := st.Plan.TaskByID(5); last == nil || last.Priority != 1 {
		t.Errorf("a task given priority 1 = %+v, want #5 there", last)
	}
	st.Plan.Tasks = nil
	if err := st.SaveDirect(); err != nil {
		t.Fatal(err)
	}
	if body := apiPOST(t, ts, "/api/suggest/add", map[string]any{
		"suggestions": []map[string]any{{"id": 1, "title": "Taken from a suggestion", "description": "d"}}}); body["ok"] != true {
		t.Fatalf("take a suggestion = %v", body)
	}
	if got := shown(); got[4] != "Taken from a suggestion" || len(got) != 4 {
		t.Errorf("a suggestion taken beside the device's three tasks is shown as %v, want it as #4", got)
	}
}

func TestTheFirstTaskOfAProjectIsNumberOne(t *testing.T) {
	dir := setupProjectDir(t, "nothing planned", nil)
	srv := New(dir, 0, "")
	st, err := state.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if id, priority := srv.newTaskPlace(dir, st); id != 1 || priority != 1 {
		t.Errorf("the first task = #%d at priority %d, want 1 and 1", id, priority)
	}
	st.Plan = &pm.Plan{Tasks: []*pm.Task{{ID: 7, Priority: 2}, {ID: 3, Priority: 9}}}
	if id, priority := srv.newTaskPlace(dir, st); id != 8 || priority != 10 {
		t.Errorf("the next task = #%d at priority %d, want 8 and 10", id, priority)
	}
}
