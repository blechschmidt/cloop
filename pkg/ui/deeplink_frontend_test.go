package ui

// The dashboard's addresses (Tasks 20417, 20534), driven through the real
// bundle in testdata/deeplink_scenarios.js: the address bar names the view on
// screen, a link opens what it names, moving around writes one history entry
// per press, and Back and Forward walk the views.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// addressView is what a scenario reads off the page after a step.
type addressView struct {
	Name      string   `json:"name"`
	Tab       string   `json:"tab"`
	Project   string   `json:"project"`
	InProject bool     `json:"in_project"`
	Details   bool     `json:"details"`
	Address   string   `json:"address"`
	Entries   int      `json:"entries"`
	Socket    string   `json:"socket"`
	Ops       []string `json:"ops"`
	Rendered  []int    `json:"rendered"`
	Asked     []string `json:"asked"`
	Toast     string   `json:"toast"`
	EditOpen  bool     `json:"edit_open"`
	Before    bool     `json:"before"`
	Error     string   `json:"error"`
}

// runAddressScenarios runs every scenario once and returns their reports by
// name, the raw JSON of each for the scenarios with a shape of their own.
func runAddressScenarios(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; cannot drive the bundle")
	}
	dir := t.TempDir()
	bundle := filepath.Join(dir, "bundle.js")
	if err := os.WriteFile(bundle, []byte(loadAssets().bundle), 0o644); err != nil {
		t.Fatal(err)
	}
	shim, err := filepath.Abs("testdata/domshim.js")
	if err != nil {
		t.Fatal(err)
	}
	scenarios, err := filepath.Abs("testdata/deeplink_scenarios.js")
	if err != nil {
		t.Fatal(err)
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
	var results map[string]json.RawMessage
	if err := json.Unmarshal(out, &results); err != nil {
		t.Fatalf("scenario output is not JSON: %v\n%s", err, out)
	}
	for name, raw := range results {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			t.Fatalf("scenario %s threw: %s", name, e.Error)
		}
	}
	return results
}

func decodeAddress(t *testing.T, results map[string]json.RawMessage, name string, into any) {
	t.Helper()
	raw, ok := results[name]
	if !ok {
		t.Fatalf("scenario %s reported nothing", name)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("scenario %s: %v\n%s", name, err, raw)
	}
}

func TestDashboard_Addresses(t *testing.T) {
	results := runAddressScenarios(t)

	t.Run("links", func(t *testing.T) {
		var v addressView
		// `cloop remote init` prints the path's slashes as %2F: the page opens
		// the project and writes the address once, in place, readable.
		decodeAddress(t, results, "project_link", &v)
		if v.Project != "beta" || v.Tab != "overview" || !strings.Contains(v.Socket, "project_idx=1") {
			t.Errorf("/?project=%%2Fsrv%%2Fbeta opened %q on %q (stream %q); want beta's Overview", v.Project, v.Tab, v.Socket)
		}
		if !reflect.DeepEqual(v.Ops, []string{"replace /?project=/srv/beta"}) || v.Entries != 1 {
			t.Errorf("/?project=%%2Fsrv%%2Fbeta: history calls %v, %d entries; want the address written once, in place",
				v.Ops, v.Entries)
		}

		v = addressView{}
		decodeAddress(t, results, "project_tab_link", &v)
		if v.Project != "beta" || v.Tab != "tasks" || !reflect.DeepEqual(v.Rendered, []int{201, 202}) {
			t.Errorf("/?project=/srv/beta&tab=tasks opened %q on %q with tasks %v; want beta's Tasks", v.Project, v.Tab, v.Rendered)
		}
		if len(v.Ops) != 0 || v.Address != "/?project=/srv/beta&tab=tasks" {
			t.Errorf("/?project=/srv/beta&tab=tasks: history calls %v, address %q; want the address left as it is",
				v.Ops, v.Address)
		}

		v = addressView{}
		decodeAddress(t, results, "task_link", &v)
		if v.Project != "beta" || v.Tab != "tasks" || !v.Details ||
			!reflect.DeepEqual(v.Asked, []string{"/api/tasks/202/details?project_idx=1"}) {
			t.Errorf("a link to beta's task 202 opened %q on %q, details shown %v, asked %v; want the task's details, "+
				"read from beta", v.Project, v.Tab, v.Details, v.Asked)
		}
		if len(v.Ops) != 0 || v.Address != "/?project=/srv/beta&tab=tasks&task=202" {
			t.Errorf("a link to a task: history calls %v, address %q; want the address left as it is", v.Ops, v.Address)
		}

		v = addressView{}
		decodeAddress(t, results, "unknown_project", &v)
		if v.InProject || v.Tab != "projects" || !strings.Contains(v.Socket, "scope=global") {
			t.Errorf("a link to a project the list does not hold: on %q, in a project %v, stream %q; want the list",
				v.Tab, v.InProject, v.Socket)
		}
		if !strings.Contains(v.Toast, "not in your list") {
			t.Errorf("a link to a project the list does not hold said %q; want it to say so", v.Toast)
		}
		if !reflect.DeepEqual(v.Ops, []string{"replace /"}) {
			t.Errorf("a link to a project the list does not hold: history calls %v; want the list's address, in place", v.Ops)
		}

		v = addressView{}
		decodeAddress(t, results, "no_link", &v)
		if v.InProject || v.Tab != "projects" || len(v.Ops) != 0 {
			t.Errorf("no link: on %q, in a project %v, history calls %v; want the list and nothing written",
				v.Tab, v.InProject, v.Ops)
		}
	})

	t.Run("navigation", func(t *testing.T) {
		var nav struct {
			Steps []addressView `json:"steps"`
		}
		decodeAddress(t, results, "navigation", &nav)
		want := []struct {
			name, op, project, tab, address string
			entries                         int
		}{
			{"open beta", "push", "beta", "overview", "/?project=/srv/beta", 2},
			{"tasks", "push", "beta", "tasks", "/?project=/srv/beta&tab=tasks", 3},
			{"settings", "push", "beta", "settings", "/?project=/srv/beta&tab=settings", 4},
			{"back to the list", "push", "", "projects", "/", 5},
			{"executors", "push", "", "executors", "/?tab=executors", 6},
			{"open gamma", "push", "gamma", "overview", "/?project=/srv/gamma", 7},
			{"back 1", "traverse", "", "executors", "/?tab=executors", 7},
			{"back 2", "traverse", "", "projects", "/", 7},
			{"back 3", "traverse", "beta", "settings", "/?project=/srv/beta&tab=settings", 7},
			{"back 4", "traverse", "beta", "tasks", "/?project=/srv/beta&tab=tasks", 7},
			{"back 5", "traverse", "beta", "overview", "/?project=/srv/beta", 7},
			{"forward 1", "traverse", "beta", "tasks", "/?project=/srv/beta&tab=tasks", 7},
			{"forward 2", "traverse", "beta", "settings", "/?project=/srv/beta&tab=settings", 7},
		}
		if len(nav.Steps) != len(want) {
			t.Fatalf("the walk reported %d steps, want %d", len(nav.Steps), len(want))
		}
		idx := map[string]string{"beta": "project_idx=1", "gamma": "project_idx=2", "": "scope=global"}
		for i, w := range want {
			got := nav.Steps[i]
			project := got.Project
			if project == "All Projects" {
				project = ""
			}
			if project != w.project || got.Tab != w.tab || got.InProject != (w.project != "") {
				t.Errorf("%s: on %q of %q (in a project %v); want %q of %q", w.name, got.Tab, got.Project, got.InProject, w.tab, w.project)
			}
			if !strings.Contains(got.Socket, idx[w.project]) {
				t.Errorf("%s: the stream is %q; want one scoped %s", w.name, got.Socket, idx[w.project])
			}
			if wantOps := []string{w.op + " " + w.address}; !reflect.DeepEqual(got.Ops, wantOps) {
				t.Errorf("%s: history calls %v; want %v", w.name, got.Ops, wantOps)
			}
			if got.Address != w.address || got.Entries != w.entries {
				t.Errorf("%s: the address reads %q with %d entries; want %q with %d", w.name, got.Address, got.Entries, w.address, w.entries)
			}
		}
	})

	t.Run("one entry per press", func(t *testing.T) {
		var r struct {
			Opened addressView `json:"opened"`
			Closed addressView `json:"closed"`
		}
		decodeAddress(t, results, "one_entry_per_press", &r)
		pushes := 0
		for _, op := range r.Opened.Ops {
			if strings.HasPrefix(op, "push ") {
				pushes++
			}
		}
		if pushes != 1 || r.Opened.Address != "/?project=/srv/beta&tab=tasks&task=201" || !r.Opened.Details {
			t.Errorf("opening a project, its Tasks and a task in one press: history calls %v, address %q, details "+
				"shown %v; want one new entry naming all three", r.Opened.Ops, r.Opened.Address, r.Opened.Details)
		}
		// Going back from there would leave the project: the entry is
		// rewritten without the task instead.
		if !reflect.DeepEqual(r.Closed.Ops, []string{"replace /?project=/srv/beta&tab=tasks"}) || r.Closed.Details ||
			r.Closed.Tab != "tasks" || r.Closed.Project != "beta" {
			t.Errorf("closing those details: history calls %v, details shown %v, on %q of %q; want beta's Tasks, "+
				"the entry rewritten in place", r.Closed.Ops, r.Closed.Details, r.Closed.Tab, r.Closed.Project)
		}
	})

	t.Run("task details", func(t *testing.T) {
		var r struct {
			Opened  addressView `json:"opened"`
			Closed  addressView `json:"closed"`
			Back    addressView `json:"back"`
			Forward addressView `json:"forward"`
		}
		decodeAddress(t, results, "task_details", &r)
		if !reflect.DeepEqual(r.Opened.Ops, []string{"push /?project=/srv/beta&tab=tasks&task=201"}) || !r.Opened.Details {
			t.Errorf("opening task 201's details: history calls %v, shown %v; want an entry of their own", r.Opened.Ops, r.Opened.Details)
		}
		if !reflect.DeepEqual(r.Closed.Ops, []string{"traverse /?project=/srv/beta&tab=tasks"}) || r.Closed.Details {
			t.Errorf("closing them: history calls %v, shown %v; want the page to go back over their entry, "+
				"writing nothing — closing and opening tasks must not pile up entries Back walks through", r.Closed.Ops, r.Closed.Details)
		}
		if r.Back.Details || r.Back.Address != "/?project=/srv/beta&tab=tasks" || r.Back.Tab != "tasks" {
			t.Errorf("Back with task 202's details open: shown %v, address %q, on %q; want them closed and beta's Tasks",
				r.Back.Details, r.Back.Address, r.Back.Tab)
		}
		if !r.Forward.Details || r.Forward.Address != "/?project=/srv/beta&tab=tasks&task=202" ||
			!reflect.DeepEqual(r.Forward.Asked, []string{"/api/tasks/202/details?project_idx=1"}) {
			t.Errorf("Forward to them again: shown %v, address %q, asked %v; want task 202's details read again",
				r.Forward.Details, r.Forward.Address, r.Forward.Asked)
		}

		var again addressView
		decodeAddress(t, results, "close_then_open_at_once", &again)
		if !again.Details || again.Address != "/?project=/srv/beta&tab=tasks&task=202" {
			t.Errorf("closing task 201's details and opening 202's at once: details shown %v, address %q; want "+
				"task 202's details and an address that names them", again.Details, again.Address)
		}

		var edit addressView
		decodeAddress(t, results, "edit_from_details", &edit)
		if !edit.EditOpen || edit.Details || edit.Address != "/?project=/srv/beta&tab=tasks" {
			t.Errorf("Edit task from the details: edit dialog open %v, details shown %v, address %q; want the edit "+
				"dialog left open by the Back that closed the details", edit.EditOpen, edit.Details, edit.Address)
		}
	})

	t.Run("Back closes dialogs", func(t *testing.T) {
		var v addressView
		decodeAddress(t, results, "back_closes_dialogs", &v)
		if !v.Before {
			t.Fatal("the scenario never opened the edit dialog")
		}
		if v.EditOpen || v.Tab != "overview" || v.Address != "/?project=/srv/beta" {
			t.Errorf("Back with the edit dialog open: still open %v, on %q at %q; want the dialog closed and beta's "+
				"Overview — left open, it would save into whichever project Back went to", v.EditOpen, v.Tab, v.Address)
		}
	})

	t.Run("project gone", func(t *testing.T) {
		var v addressView
		decodeAddress(t, results, "project_gone", &v)
		if v.InProject || v.Tab != "projects" || !reflect.DeepEqual(v.Ops, []string{"replace /"}) || v.Entries != 2 {
			t.Errorf("the open project left the list: on %q, in a project %v, history calls %v, %d entries; want the "+
				"list, written in place of the project's entry", v.Tab, v.InProject, v.Ops, v.Entries)
		}
	})

	t.Run("one project", func(t *testing.T) {
		var r struct {
			Landing     addressView `json:"landing"`
			Tasks       addressView `json:"tasks"`
			TabLink     addressView `json:"tab_link"`
			ProjectLink addressView `json:"project_link"`
			Other       addressView `json:"other_project"`
		}
		decodeAddress(t, results, "one_project", &r)
		if r.Landing.Tab != "overview" || len(r.Landing.Ops) != 0 || r.Landing.Address != "/" {
			t.Errorf("a hub of one project: on %q, history calls %v, address %q; want its Overview at /", r.Landing.Tab, r.Landing.Ops, r.Landing.Address)
		}
		if r.Tasks.Tab != "tasks" || !reflect.DeepEqual(r.Tasks.Ops, []string{"push /?tab=tasks"}) {
			t.Errorf("its Tasks: on %q, history calls %v; want /?tab=tasks", r.Tasks.Tab, r.Tasks.Ops)
		}
		if r.TabLink.Tab != "tasks" || len(r.TabLink.Ops) != 0 {
			t.Errorf("/?tab=tasks on a hub of one project: on %q, history calls %v; want its Tasks", r.TabLink.Tab, r.TabLink.Ops)
		}
		if r.ProjectLink.Tab != "tasks" || !r.ProjectLink.InProject ||
			!reflect.DeepEqual(r.ProjectLink.Ops, []string{"replace /?tab=tasks"}) {
			t.Errorf("a link naming the only project: on %q (in a project %v), history calls %v; want its Tasks, the "+
				"project left unnamed as the hub's only one", r.ProjectLink.Tab, r.ProjectLink.InProject, r.ProjectLink.Ops)
		}
		// The link names a project this hub does not list: the hub's only
		// project is in view, and the link's tab and task, which would be
		// that project's, are not opened.
		if r.Other.Tab != "overview" || r.Other.Details || !strings.Contains(r.Other.Toast, "not in your list") ||
			!reflect.DeepEqual(r.Other.Ops, []string{"replace /"}) {
			t.Errorf("a link to another project's task on a hub of one: on %q, details shown %v, said %q, history "+
				"calls %v; want the only project's Overview, no task opened, and why", r.Other.Tab, r.Other.Details,
				r.Other.Toast, r.Other.Ops)
		}
	})

	t.Run("a press during boot stays", func(t *testing.T) {
		var r struct {
			Tab     addressView `json:"tab"`
			Project addressView `json:"project"`
		}
		decodeAddress(t, results, "press_during_boot", &r)
		for _, c := range []struct {
			how, address string
			v            addressView
		}{
			{"a tab pressed", "/?tab=tasks", r.Tab},
			// Opened, the project is named, as one opened from its card is.
			{"a project opened and its tab pressed", "/?project=/srv/alpha&tab=tasks", r.Project},
		} {
			if c.v.Error != "" {
				t.Fatalf("%s while the page loaded: %s", c.how, c.v.Error)
			}
			if c.v.Tab != "tasks" || c.v.Address != c.address || !reflect.DeepEqual(c.v.Ops, []string{"replace " + c.address}) {
				t.Errorf("%s while a hub of one project loaded: on %q at %q, history calls %v; want the Tasks tab "+
					"kept at %s, written in place — boot must not reset it to the Overview", c.how, c.v.Tab, c.v.Address,
					c.v.Ops, c.address)
			}
		}
	})

	t.Run("sign-in keeps the view", func(t *testing.T) {
		var r struct {
			Went    string `json:"went"`
			Address string `json:"address"`
		}
		decodeAddress(t, results, "sign_in_keeps_the_view", &r)
		if want := "/auth/login?return=%2F%3Fproject%3D%2Fsrv%2Fbeta%26tab%3Dtasks"; r.Went != want {
			t.Errorf("signing in again went to %q; want %q, back to beta's Tasks", r.Went, want)
		}
	})
}
