package ui

// A project's schedules over REST (Task 20546): who may read and change them,
// the definitions the hub takes and refuses, ownership and its takeover,
// firing one now, the history, the preview the dialog draws, and what open
// dashboards are told.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/scheduler"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func TestSchedules_RoutesAreClassified(t *testing.T) {
	want := map[string]struct {
		perm authz.Permission
		sudo sudoRule
	}{
		"GET /api/projects/{idx}/schedules":               {authz.PermProjectRead, sudoNone},
		"POST /api/projects/{idx}/schedules":              {authz.PermProjectWrite, sudoWrites},
		"GET /api/projects/{idx}/schedules/preview":       {authz.PermProjectRead, sudoNone},
		"GET /api/projects/{idx}/schedules/{id}":          {authz.PermProjectRead, sudoNone},
		"PUT /api/projects/{idx}/schedules/{id}":          {authz.PermProjectWrite, sudoHandler},
		"DELETE /api/projects/{idx}/schedules/{id}":       {authz.PermProjectWrite, sudoWrites},
		"POST /api/projects/{idx}/schedules/{id}/enable":  {authz.PermProjectWrite, sudoHandler},
		"POST /api/projects/{idx}/schedules/{id}/disable": {authz.PermProjectWrite, sudoNone},
		"POST /api/projects/{idx}/schedules/{id}/run":     {authz.PermProjectWrite, sudoNone},
		"GET /api/projects/{idx}/schedules/{id}/history":  {authz.PermProjectRead, sudoNone},
	}
	seen := 0
	for _, rs := range (&Server{WorkDir: t.TempDir()}).routeTable() {
		if !strings.Contains(rs.Pattern, "/schedules") {
			continue
		}
		w, ok := want[rs.Pattern]
		if !ok {
			t.Errorf("%s is a schedules route nobody classified", rs.Pattern)
			continue
		}
		seen++
		if rs.Perm != w.perm || rs.Sudo != w.sudo || rs.Scope != scopeProjectIdx || len(rs.MethodPerms) > 0 {
			t.Errorf("%s: perm %s sudo %v scope %v, want %s, %v, the project index", rs.Pattern, rs.Perm, rs.Sudo,
				rs.Scope, w.perm, w.sudo)
		}
	}
	if seen != len(want) {
		t.Errorf("found %d of the %d schedules routes", seen, len(want))
	}
	// A maintainer's, never an operator's or a viewer's.
	for _, role := range authz.AllRoles {
		holds := false
		for _, p := range role.Permissions() {
			if p == authz.PermProjectWrite {
				holds = true
			}
		}
		if holds != (role == authz.RoleMaintainer || role == authz.RoleAdmin) {
			t.Errorf("role %s holds project.write = %v", role, holds)
		}
	}
}

// schedCall sends a request and decodes a JSON object answer.
func schedCall(t *testing.T, c *http.Client, base, method, path string, body any, hdr http.Header) (int, map[string]any) {
	t.Helper()
	var rdr io.Reader = http.NoBody
	if body != nil {
		var b []byte
		switch v := body.(type) {
		case string:
			b = []byte(v)
		default:
			var err error
			if b, err = json.Marshal(body); err != nil {
				t.Fatal(err)
			}
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, base+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header[k] = v
	}
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	if len(out) == 0 && len(raw) > 0 {
		out["_raw"] = string(raw)
	}
	return resp.StatusCode, out
}

// errText is an error answer's message.
func errText(body map[string]any) string {
	if e, ok := body["error"].(map[string]any); ok {
		m, _ := e["message"].(string)
		return m
	}
	m, _ := body["error"].(string)
	return m
}

func scheduleBody(name, cron string) map[string]any {
	return map[string]any{"name": name, "cron": cron, "tz": "Europe/Berlin", "enabled": true,
		"template": map[string]any{"title": "Scan the dependencies", "description": "Run the scanners."},
		"overlap":  "skip", "missed": "run_once"}
}

// newOpenScheduleHub is a hub without sign-in, serving its own project and a
// second one.
func newOpenScheduleHub(t *testing.T) (*Server, string, string, string) {
	t.Helper()
	t.Setenv(multiui.EnvRoot, t.TempDir())
	hub := setupProjectDir(t, "the hub's goal", nil)
	other := setupProjectDir(t, "the other project's goal", nil)
	srv := New(hub, 0, "")
	srv.Projects = []string{other}
	srv.RPS, srv.Burst = 10000, 10000
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts.URL, hub, other
}

// The whole round on a hub without sign-in, where its one operator owns every
// schedule: make one from a preset, read it, preview, change, pause, resume,
// read its history, and delete it — and the definitions the hub refuses.
func TestSchedules_TheRoundOnAHubWithoutSignIn(t *testing.T) {
	srv, base, _, _ := newOpenScheduleHub(t)
	list := func() map[string]any {
		t.Helper()
		code, body := schedCall(t, nil, base, "GET", "/api/projects/0/schedules", nil, nil)
		if code != http.StatusOK {
			t.Fatalf("list = %d %v", code, body)
		}
		return body
	}
	body := list()
	if body["can_manage"] != true || body["can_run"] != true || body["you"] != schedule.LocalOwner ||
		body["min_interval_minutes"] != float64(5) || len(body["schedules"].([]any)) != 0 {
		t.Fatalf("an empty list = %v", body)
	}
	presets, _ := body["presets"].([]any)
	if len(presets) != 3 {
		t.Fatalf("presets = %v", presets)
	}

	// From the security scan preset, as the dialog sends it.
	scan, _ := schedule.PresetByKey(schedule.PresetSecurityScan)
	spec := scan.Spec
	spec.TZ = "Europe/Berlin"
	code, made := schedCall(t, nil, base, "POST", "/api/projects/0/schedules", spec, nil)
	if code != http.StatusCreated {
		t.Fatalf("create = %d %v", code, made)
	}
	sc := made["schedule"].(map[string]any)
	id := sc["id"].(string)
	if sc["owner"] != schedule.LocalOwner || sc["yours"] != true ||
		sc["describe"] != "every Monday at 03:00 Europe/Berlin" || len(sc["next"].([]any)) != 5 ||
		!strings.HasPrefix(sc["next_run_zone"].(string), "Mon ") {
		t.Fatalf("created = %v", sc)
	}
	if rows := controlAuditOf(t, srv, auditaction.ActionScheduleCreate); len(rows) != 1 || rows[0]["owner"] != schedule.LocalOwner {
		t.Errorf("schedule.create rows = %v", rows)
	}

	// The list, and one.
	got := list()["schedules"].([]any)
	if len(got) != 1 || got[0].(map[string]any)["name"] != "Security scan" {
		t.Fatalf("list = %v", got)
	}
	if code, one := schedCall(t, nil, base, "GET", "/api/projects/0/schedules/"+id, nil, nil); code != http.StatusOK ||
		one["schedule"].(map[string]any)["id"] != id {
		t.Fatalf("get = %d %v", code, one)
	}

	// The preview the dialog draws, and the refusals it shows as the user
	// types.
	code, prev := schedCall(t, nil, base, "GET", "/api/projects/0/schedules/preview?cron="+url.QueryEscape("0 9 * * 1")+
		"&tz="+url.QueryEscape("Europe/Berlin"), nil, nil)
	if code != http.StatusOK || prev["describe"] != "every Monday at 09:00 Europe/Berlin" || len(prev["next"].([]any)) != 5 {
		t.Fatalf("preview = %d %v", code, prev)
	}
	for _, bad := range []struct{ cron, tz, says string }{
		{"* * * * *", "UTC", "more often than the floor"},
		{"0 9 * * 1", "Mars/Olympus", "not a time zone"},
		{"0 9 31 2 *", "UTC", "can never fire"},
		{"", "UTC", "empty"},
	} {
		code, prev := schedCall(t, nil, base, "GET", "/api/projects/0/schedules/preview?cron="+url.QueryEscape(bad.cron)+
			"&tz="+url.QueryEscape(bad.tz), nil, nil)
		if code != http.StatusBadRequest || !strings.Contains(errText(prev), bad.says) {
			t.Errorf("preview %q in %q = %d %v, want 400 saying %q", bad.cron, bad.tz, code, prev, bad.says)
		}
	}

	// Refused definitions, each saying why.
	for _, bad := range []struct {
		body any
		says string
	}{
		{scheduleBody("Too often", "*/2 * * * *"), "more often than the floor"},
		{scheduleBody("Security scan", "0 9 * * 1"), "has that name"},
		{map[string]any{"name": "x", "cron": "0 9 * * 1", "tz": "UTC", "template": map[string]any{"title": ""}}, "title is empty"},
		{map[string]any{"name": "x", "cron": "0 9 * * 1", "tz": "UTC", "template": map[string]any{"title": "t"},
			"overlap": "always"}, "overlap policy"},
		{map[string]any{"name": "x", "cron": "0 9 * * 1", "tz": "UTC", "template": map[string]any{"title": "t",
			"requirements": []int{9}}}, "no requirement R-9"},
		{map[string]any{"name": "x", "cron": "0 9 * * 1", "tz": "UTC", "template": map[string]any{"title": "t"},
			"owner": "someone@else"}, "unknown field"},
		{map[string]any{"name": "x", "cron": "0 9 * * 1", "tz": "UTC", "template": map[string]any{"title": "t",
			"gate_before": true}}, "needs human_gate"},
	} {
		code, out := schedCall(t, nil, base, "POST", "/api/projects/0/schedules", bad.body, nil)
		if code != http.StatusBadRequest && code != http.StatusConflict || !strings.Contains(errText(out), bad.says) {
			t.Errorf("create %v = %d %v, want a refusal saying %q", bad.body, code, out, bad.says)
		}
	}

	// Change it: every Wednesday instead, and a review gate ahead of its task.
	spec.Cron = "30 7 * * wed"
	spec.Template.HumanGate, spec.Template.GateBefore = true, true
	code, upd := schedCall(t, nil, base, "PUT", "/api/projects/0/schedules/"+id, spec, nil)
	if code != http.StatusOK || upd["schedule"].(map[string]any)["describe"] != "every Wednesday at 07:30 Europe/Berlin" {
		t.Fatalf("update = %d %v", code, upd)
	}
	// Pause and resume.
	code, off := schedCall(t, nil, base, "POST", "/api/projects/0/schedules/"+id+"/disable", nil, nil)
	if code != http.StatusOK || off["schedule"].(map[string]any)["enabled"] != false ||
		off["schedule"].(map[string]any)["next_run_at"] != nil {
		t.Fatalf("disable = %d %v", code, off)
	}
	code, on := schedCall(t, nil, base, "POST", "/api/projects/0/schedules/"+id+"/enable", map[string]any{}, nil)
	if code != http.StatusOK || on["schedule"].(map[string]any)["enabled"] != true {
		t.Fatalf("enable = %d %v", code, on)
	}
	// Its history: nothing has fired yet.
	code, hist := schedCall(t, nil, base, "GET", "/api/projects/0/schedules/"+id+"/history?limit=10", nil, nil)
	if code != http.StatusOK || len(hist["firings"].([]any)) != 0 || hist["name"] != "Security scan" {
		t.Fatalf("history = %d %v", code, hist)
	}
	if code, _ := schedCall(t, nil, base, "GET", "/api/projects/0/schedules/"+id+"/history?limit=0", nil, nil); code != http.StatusBadRequest {
		t.Errorf("a history limit of 0 = %d", code)
	}

	// The guards every change meets: JSON only, and a page on another site
	// may not make one.
	if code, _ := schedCall(t, nil, base, "POST", "/api/projects/0/schedules", "name=x",
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}); code != http.StatusUnsupportedMediaType {
		t.Errorf("a form body = %d, want 415", code)
	}
	if code, _ := schedCall(t, nil, base, "DELETE", "/api/projects/0/schedules/"+id, nil,
		http.Header{"Origin": {"https://evil.example"}, "Sec-Fetch-Site": {"cross-site"}}); code != http.StatusForbidden {
		t.Errorf("a cross-site delete = %d, want 403", code)
	}
	// Another project's index does not reach this schedule.
	if code, _ := schedCall(t, nil, base, "GET", "/api/projects/1/schedules/"+id, nil, nil); code != http.StatusNotFound {
		t.Errorf("the schedule through the other project = %d, want 404", code)
	}
	if code, _ := schedCall(t, nil, base, "POST", "/api/projects/1/schedules/"+id+"/disable", nil, nil); code != http.StatusNotFound {
		t.Errorf("disabling it through the other project = %d, want 404", code)
	}
	if code, _ := schedCall(t, nil, base, "GET", "/api/projects/0/schedules/sch_nonsense", nil, nil); code != http.StatusNotFound {
		t.Errorf("a malformed id = %d, want 404", code)
	}

	// Delete it.
	if code, out := schedCall(t, nil, base, "DELETE", "/api/projects/0/schedules/"+id, nil, nil); code != http.StatusOK || out["name"] != "Security scan" {
		t.Fatalf("delete = %d %v", code, out)
	}
	if n := len(list()["schedules"].([]any)); n != 0 {
		t.Fatalf("%d schedules after the delete", n)
	}
	if code, _ := schedCall(t, nil, base, "GET", "/api/projects/0/schedules/"+id, nil, nil); code != http.StatusNotFound {
		t.Errorf("a deleted schedule = %d, want 404", code)
	}
	if rows := controlAuditOf(t, srv, auditaction.ActionScheduleDelete); len(rows) != 1 {
		t.Errorf("schedule.delete rows = %v", rows)
	}
}

// controlAuditOf lists the payloads of a hub's control-plane rows of action.
func controlAuditOf(t *testing.T, srv *Server, action auditaction.Action) []map[string]any {
	t.Helper()
	cp, err := srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	rows, _, err := cp.ListAuditEvents(statedb.AuditFilter{EventType: string(action)})
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, r := range rows {
		var p map[string]any
		_ = json.Unmarshal([]byte(r.Payload), &p)
		out = append(out, p)
	}
	return out
}

// On a hub with sign-in: a project's readers may list its schedules and
// change none of them, nobody reaches the schedules of a project they cannot
// read, and a person sees only their own projects' schedules.
func TestSchedules_ReadersMayLookAndNotTouch(t *testing.T) {
	f, other := newReadersFixture(t)
	// alice owns both projects; bob is a viewer of the first one only.
	if code, body := f.call(t, f.alice, http.MethodPost, f.membersURL(t, f.alice),
		map[string]any{"identity": bobEmail, "role": "viewer"}); code != http.StatusCreated {
		t.Fatalf("share with bob: %d %v", code, body)
	}
	aliceIdx := f.idx(t, f.alice, f.project)
	otherIdx := f.idx(t, f.alice, other)
	base := f.ts.URL
	code, made := schedCall(t, f.alice, base, "POST", "/api/projects/"+itoa(aliceIdx)+"/schedules", scheduleBody("Nightly", "0 2 * * *"), nil)
	if code != http.StatusCreated {
		t.Fatalf("alice creates: %d %v", code, made)
	}
	id := made["schedule"].(map[string]any)["id"].(string)
	code, made = schedCall(t, f.alice, base, "POST", "/api/projects/"+itoa(otherIdx)+"/schedules", scheduleBody("Other", "0 3 * * *"), nil)
	if code != http.StatusCreated {
		t.Fatalf("alice creates on her other project: %d %v", code, made)
	}
	otherID := made["schedule"].(map[string]any)["id"].(string)

	bobIdx := f.idx(t, f.bob, f.project)
	if bobIdx < 0 || f.idx(t, f.bob, other) >= 0 {
		t.Fatalf("bob's list: the shared project at %d, alice's other one at %d", bobIdx, f.idx(t, f.bob, other))
	}
	bp := "/api/projects/" + itoa(bobIdx) + "/schedules"
	code, list := schedCall(t, f.bob, base, "GET", bp, nil, nil)
	if code != http.StatusOK || list["can_manage"] != false || list["can_run"] != false || list["presets"] != nil {
		t.Fatalf("bob's list = %d %v", code, list)
	}
	scs := list["schedules"].([]any)
	if len(scs) != 1 || scs[0].(map[string]any)["owner"] != aliceEmail || scs[0].(map[string]any)["yours"] != false {
		t.Fatalf("bob sees %v", scs)
	}
	if code, _ := schedCall(t, f.bob, base, "GET", bp+"/"+id+"/history", nil, nil); code != http.StatusOK {
		t.Errorf("bob reads the history: %d", code)
	}
	// Every change is refused to a viewer.
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", bp, scheduleBody("Bob's", "0 4 * * *")},
		{"PUT", bp + "/" + id, scheduleBody("Nightly", "0 5 * * *")},
		{"DELETE", bp + "/" + id, nil},
		{"POST", bp + "/" + id + "/disable", nil},
		{"POST", bp + "/" + id + "/enable", map[string]any{"take_over": true}},
		{"POST", bp + "/" + id + "/run", nil},
	} {
		if code, out := schedCall(t, f.bob, base, c.method, c.path, c.body, nil); code != http.StatusForbidden {
			t.Errorf("bob %s %s = %d %v, want 403", c.method, c.path, code, out)
		}
	}
	// Alice's other project's schedule is not reachable through the one
	// shared with bob, and carol, who can read neither, reads nothing.
	if code, _ := schedCall(t, f.bob, base, "GET", bp+"/"+otherID, nil, nil); code != http.StatusNotFound {
		t.Errorf("another project's schedule through the shared one = %d, want 404", code)
	}
	if code, _ := schedCall(t, f.alice, base, "GET", "/api/projects/"+itoa(aliceIdx)+"/schedules/"+otherID, nil, nil); code != http.StatusNotFound {
		t.Errorf("alice's other project's schedule through the first = %d, want 404", code)
	}
	if code, _ := schedCall(t, f.carol, base, "GET", "/api/projects/0/schedules", nil, nil); code != http.StatusNotFound &&
		code != http.StatusBadRequest && code != http.StatusForbidden {
		t.Errorf("carol, who can read nothing, lists schedules: %d", code)
	}
	if got, _ := f.srv.controlPlaneDB(); got != nil {
		defer got.Close()
		sc, err := got.Schedule(f.project, id)
		if err != nil || sc.Name != "Nightly" || !sc.Enabled {
			t.Errorf("after bob's refused changes the schedule is %+v, %v", sc, err)
		}
	}
}

// Ownership: a maintainer who does not own a schedule is refused an edit and
// an enabling until they take it over, and may disable it; creating and
// deleting ask for a recent sign-in; firing one now acts for whoever asks.
func TestSchedules_OwnershipSudoAndRunNow(t *testing.T) {
	h := newScheduleHub(t)
	h.run(t, "alice") // a Claude home of her own on this hub
	h.run(t, "bob")
	base := "/api/projects/0/schedules"
	code, made := h.do(t, "alice", "POST", base, scheduleBody("Nightly scan", "0 2 * * *"))
	if code != http.StatusCreated {
		t.Fatalf("alice creates: %d %v", code, made)
	}
	sc := made["schedule"].(map[string]any)
	id := sc["id"].(string)
	if sc["owner"] != resumeAlice || sc["yours"] != true {
		t.Fatalf("created = %v", sc)
	}
	// Bob, a maintainer too, sees it is not his.
	code, list := h.do(t, "bob", "GET", base, nil)
	if code != http.StatusOK || list["you"] != resumeBob || list["schedules"].([]any)[0].(map[string]any)["yours"] != false {
		t.Fatalf("bob's list = %d %v", code, list)
	}
	edit := scheduleBody("Nightly scan", "0 3 * * *")
	code, out := h.do(t, "bob", "PUT", base+"/"+id, edit)
	if code != http.StatusConflict || detailOf(out, "owner") != resumeAlice || !strings.Contains(errText(out), "take it over") {
		t.Fatalf("bob's edit of alice's schedule = %d %v", code, out)
	}
	// Disabling acts for nobody.
	if code, out := h.do(t, "bob", "POST", base+"/"+id+"/disable", nil); code != http.StatusOK {
		t.Fatalf("bob disables it: %d %v", code, out)
	}
	if code, out := h.do(t, "bob", "POST", base+"/"+id+"/enable", map[string]any{}); code != http.StatusConflict {
		t.Fatalf("bob enables alice's schedule: %d %v", code, out)
	}
	code, out = h.do(t, "bob", "POST", base+"/"+id+"/enable", map[string]any{"take_over": true})
	if code != http.StatusOK || out["schedule"].(map[string]any)["owner"] != resumeBob {
		t.Fatalf("bob takes it over by enabling it: %d %v", code, out)
	}
	// Alice edits it back, taking it over in the same write.
	edit["take_over"] = true
	code, out = h.do(t, "alice", "PUT", base+"/"+id, edit)
	if code != http.StatusOK || out["schedule"].(map[string]any)["owner"] != resumeAlice ||
		out["schedule"].(map[string]any)["cron"] != "0 3 * * *" {
		t.Fatalf("alice takes it back: %d %v", code, out)
	}

	// Run now, by bob: the task is created now, the next firing is where it
	// was, and the run acts for bob — not for alice, whose schedule it is.
	before, _ := h.readSchedule(t, id)
	code, out = h.do(t, "bob", "POST", base+"/"+id+"/run", nil)
	if code != http.StatusOK || out["run"] != string(schedule.RunStarted) || out["task_id"] == nil {
		t.Fatalf("bob's run now = %d %v", code, out)
	}
	h.settle(t)
	h.lastRanFor(t, resumeBob, "the run a person asked for now")
	after, fs := h.readSchedule(t, id)
	if !after.NextRunAt.Equal(before.NextRunAt) || after.Owner != resumeAlice {
		t.Errorf("run now moved the schedule: next %s → %s, owner %s", before.NextRunAt, after.NextRunAt, after.Owner)
	}
	f := onlyFiringOf(t, fs)
	if f.RequestedBy != resumeBob || f.Run != string(schedule.RunStarted) || f.TaskID != int(out["task_id"].(float64)) {
		t.Fatalf("the firing = %+v", f)
	}
	tasks := h.scheduleTasks(t, id)
	if len(tasks) != 1 || tasks[0].ScheduleID != id {
		t.Fatalf("tasks = %+v", tasks)
	}
	if rows := h.controlAudit(t, auditaction.ActionScheduleRun); len(rows) != 1 || rows[0]["requested_by"] != resumeBob {
		t.Errorf("schedule.run rows = %v", rows)
	}
	// Its task done, its history says so — and a second run now while one
	// is pending is refused by the overlap policy.
	code, hist := h.do(t, "alice", "GET", base+"/"+id+"/history", nil)
	if code != http.StatusOK || len(hist["firings"].([]any)) != 1 ||
		hist["firings"].([]any)[0].(map[string]any)["requested_by"] != resumeBob {
		t.Fatalf("history = %d %v", code, hist)
	}
	setTaskStatus(t, h.dir, tasks[0].ID, pm.TaskPending)
	if code, out := h.do(t, "alice", "POST", base+"/"+id+"/run", nil); code != http.StatusConflict ||
		!strings.Contains(errText(out), "still pending or running") {
		t.Fatalf("a run now while its task waits = %d %v", code, out)
	}

	// Creating and deleting ask for a recent sign-in; an edit does not.
	h.staleSignIn(t, "bob")
	if code, out := h.do(t, "bob", "POST", base, scheduleBody("Bob's", "0 6 * * *")); code != http.StatusUnauthorized ||
		!strings.Contains(strings.ToUpper(errCode(out)), "REAUTH") {
		t.Errorf("a stale sign-in creates: %d %v, want 401 REAUTH_REQUIRED", code, out)
	}
	if code, out := h.do(t, "bob", "DELETE", base+"/"+id, nil); code != http.StatusUnauthorized {
		t.Errorf("a stale sign-in deletes: %d %v, want 401", code, out)
	}
	if code, out := h.do(t, "bob", "POST", base+"/"+id+"/disable", nil); code != http.StatusOK {
		t.Errorf("a stale sign-in disables: %d %v, want 200", code, out)
	}
	// Taking one over makes it act for the person taking it, as making one
	// does: it asks for the same recent sign-in, by an edit or a resume.
	edit["take_over"] = true
	if code, out := h.do(t, "bob", "PUT", base+"/"+id, edit); code != http.StatusUnauthorized {
		t.Errorf("a stale sign-in takes it over by an edit: %d %v, want 401", code, out)
	}
	if code, out := h.do(t, "bob", "POST", base+"/"+id+"/enable", map[string]any{"take_over": true}); code != http.StatusUnauthorized {
		t.Errorf("a stale sign-in takes it over by a resume: %d %v, want 401", code, out)
	}
	if got, _ := h.readSchedule(t, id); got.Owner != resumeAlice {
		t.Errorf("the schedule's owner after the refused takeovers = %s", got.Owner)
	}
}

// A run a person asked for out of turn, decided by the hub member that holds
// the project's device, acts for that person — never for the schedule's
// owner, whose schedule it is.
func TestSchedules_AHandedOffRunNowActsForWhoAsked(t *testing.T) {
	h := newScheduleHub(t)
	h.run(t, "alice")
	h.run(t, "bob")
	sc := h.addSchedule(t, resumeAlice, "Nightly scan")
	cp, err := h.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	pdb, err := openScheduleProject(h.project(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pdb.Close()
	// Bob's run now on another member, which created the task and handed the
	// run on rather than decide it itself.
	claim, err := cp.FireNow(h.project(t), sc.ID, schedule.Instances{}, statedb.RunNowOptions{
		ClaimedBy: "another-member", RequestedBy: resumeBob, Actor: resumeBob, DecideRun: true})
	if err != nil {
		t.Fatal(err)
	}
	done, err := statedb.FinishFiring(cp, pdb, claim, resumeBob)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(scheduleRunCall{Project: h.project(t), ScheduleID: sc.ID, FireAt: done.FireAt})
	req := httptest.NewRequest(http.MethodPost, clusterAPIScheduleRun, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.srv.handleClusterScheduleRun(rec, req)
	var reply struct {
		Run, Reason string
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil || reply.Run != string(schedule.RunStarted) {
		t.Fatalf("the member's decision = %d %s", rec.Code, rec.Body.String())
	}
	h.settle(t)
	h.lastRanFor(t, resumeBob, "the run now another member decided")
}

// detailOf is a detail of an error answer.
func detailOf(body map[string]any, key string) string {
	e, _ := body["error"].(map[string]any)
	d, _ := e["details"].(map[string]any)
	v, _ := d[key].(string)
	return v
}

// setTaskStatus writes a task's status in the project at dir.
func setTaskStatus(t *testing.T, dir string, id int, status pm.TaskStatus) {
	t.Helper()
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	task, err := db.LoadTask(id)
	if err != nil {
		t.Fatal(err)
	}
	task.Status = status
	if err := db.UpsertTask(task); err != nil {
		t.Fatal(err)
	}
}

// staleSignIn signs who in again with a sign-in made three hours ago: past the
// hub's sudo window.
func (h *resumeHub) staleSignIn(t *testing.T, who string) {
	t.Helper()
	idp := h.idp
	if idp == nil {
		t.Fatal("the rig keeps no identity provider")
	}
	idp.setSignedInAt(time.Now().Add(-3 * time.Hour))
	defer idp.setSignedInAt(time.Time{})
	sub, email, groups := "sub-"+who, who+"@example.com", []string{"engineers"}
	idp.sub, idp.email, idp.groups = sub, email, groups
	c := jarClient(t)
	login(t, c, h.ts)
	h.clients[who] = c
}

// schedulesFeed collects the schedules_update notices a dashboard socket is
// sent.
type schedulesFeed struct {
	notices chan schedulesNotice
}

func openSchedulesWS(t *testing.T, srv *Server, base string, c *http.Client, idx int, room string) *schedulesFeed {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	before := srv.roomSize(room)
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(base, "http")+"/api/ws?project_idx="+itoa(idx),
		&websocket.DialOptions{HTTPClient: c})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	feed := &schedulesFeed{notices: make(chan schedulesNotice, 32)}
	go func() {
		for {
			_, raw, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var msg wsMessage
			if json.Unmarshal(raw, &msg) != nil || msg.Type != "schedules_update" {
				continue
			}
			var n schedulesNotice
			if json.Unmarshal(msg.Data, &n) == nil {
				feed.notices <- n
			}
		}
	}()
	waitCluster(t, "the socket to join its project's room", func() bool { return srv.roomSize(room) > before })
	return feed
}

func (f *schedulesFeed) until(t *testing.T, what string, pred func(schedulesNotice) bool) schedulesNotice {
	t.Helper()
	deadline := time.After(5 * time.Second)
	var seen []schedulesNotice
	for {
		select {
		case n := <-f.notices:
			seen = append(seen, n)
			if pred(n) {
				return n
			}
		case <-deadline:
			t.Fatalf("no %s was pushed; got %+v", what, seen)
			return schedulesNotice{}
		}
	}
}

func (f *schedulesFeed) quiet(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case n := <-f.notices:
		t.Fatalf("pushed %+v, and should have been told nothing", n)
	case <-time.After(d):
	}
}

// A change, and a firing the leader settles, are pushed to the project's
// dashboards whose credential may read it — and to nobody else.
func TestSchedules_ChangesArePushedToThoseWhoMayRead(t *testing.T) {
	f, other := newReadersFixture(t)
	if code, body := f.call(t, f.alice, http.MethodPost, f.membersURL(t, f.alice),
		map[string]any{"identity": bobEmail, "role": "viewer"}); code != http.StatusCreated {
		t.Fatalf("share with bob: %d %v", code, body)
	}
	base := f.ts.URL
	aliceIdx := f.idx(t, f.alice, f.project)
	bobFeed := openSchedulesWS(t, f.srv, base, f.bob, f.idx(t, f.bob, f.project), f.project)
	aliceOther := openSchedulesWS(t, f.srv, base, f.alice, f.idx(t, f.alice, other), other)

	code, made := schedCall(t, f.alice, base, "POST", "/api/projects/"+itoa(aliceIdx)+"/schedules", scheduleBody("Nightly", "0 2 * * *"), nil)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, made)
	}
	id := made["schedule"].(map[string]any)["id"].(string)
	n := bobFeed.until(t, "notice of the new schedule", func(n schedulesNotice) bool { return n.ScheduleID == id })
	if n.Change != "created" || n.Project != f.project {
		t.Fatalf("bob was told %+v", n)
	}
	// The other project's dashboard hears nothing of it.
	aliceOther.quiet(t, 300*time.Millisecond)

	// A firing the dispatcher settles is pushed too.
	f.srv.scheduleSettled(scheduler.Result{Project: f.project, ScheduleID: id,
		Outcome: string(schedule.OutcomeSkippedOverlap)})
	bobFeed.until(t, "notice of the firing", func(n schedulesNotice) bool { return n.Change == "fired" && n.ScheduleID == id })

	// Bob's access withdrawn, he is told nothing more.
	if code, body := f.call(t, f.alice, http.MethodDelete, f.membersURL(t, f.alice)+"?identity="+url.QueryEscape(bobEmail), nil); code != http.StatusOK {
		t.Fatalf("unshare: %d %v", code, body)
	}
	f.srv.deliverSchedulesNotice(schedulesNotice{Project: f.project, ScheduleID: id, Change: "updated"})
	select {
	case n := <-bobFeed.notices:
		if n.Change == "updated" {
			t.Fatalf("a viewer whose access was withdrawn was told %+v", n)
		}
	case <-time.After(300 * time.Millisecond):
	}
}
