package openrouter_test

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestOpenRouterEndToEnd is the suite: see the package documentation for the
// scenes. They build on each other and run in order; the first to fail stops
// the rest.
func TestOpenRouterEndToEnd(t *testing.T) {
	s := newScene(t)
	s.startHub()
	admin := s.person(adminEmail)
	// alice keeps the project; bob and carol run it.
	for _, m := range []struct{ email, role string }{
		{aliceEmail, "maintainer"}, {bobEmail, "operator"}, {carolEmail, "operator"},
	} {
		admin.must(http.StatusCreated, http.MethodPost, fmt.Sprintf("/api/projects/%d/members", admin.project()),
			map[string]string{"identity": m.email, "role": m.role})
	}
	s.startAgent()
	admin.must(http.StatusOK, http.MethodPost, fmt.Sprintf("/api/projects/%d/executor", admin.project()),
		map[string]any{"executor_id": s.executorID})

	scene := func(name string, play func()) bool {
		return t.Run(name, func(st *testing.T) {
			prev := s.t
			s.t = st
			defer func() { s.t = prev }()
			play()
		})
	}
	ok := scene("keys", s.storeKeys) &&
		scene("alice-run", s.aliceRun) &&
		scene("out-of-credits", s.outOfCredits) &&
		scene("carol-run", s.carolRun) &&
		scene("no-key-refused", s.noKeyRefused) &&
		scene("nowhere-else", s.nowhereElse)
	if !ok {
		t.Fatal("a scene failed; the scenes after it did not run")
	}
}

// keys returns the three keys by whose they are.
func (s *scene) keys() map[string]string {
	return map[string]string{"alice's key": s.aliceKey, "carol's key": s.carolKey, "the hub's own key": s.hubKey}
}

// storeKeys: alice pastes her key into the project's OpenRouter key card,
// which stores it as her personal secret and grants it to the project; carol
// stores hers on the Secrets tab and grants it from the card. The card then
// says each of them has a key for the project's sandbox, and bob none; the
// dashboard's catalogue and key status are fetched with the asker's own key.
func (s *scene) storeKeys() {
	t := s.t
	alice, bob, carol := s.person(aliceEmail), s.person(bobEmail), s.person(carolEmail)
	card := func(p *person) string { return fmt.Sprintf("/api/projects/%d/harness-credential", p.project()) }
	needles := needlesFor(s.keys())
	answers := []response{
		alice.must(http.StatusOK, http.MethodPost, card(alice), map[string]any{"token": s.aliceKey}),
	}

	var stored struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	}
	r := carol.must(http.StatusOK, http.MethodPost, "/api/secrets", map[string]any{
		"name": "carol-openrouter", "kind": "openrouter_api_key", "payload": s.carolKey, "personal": true})
	r.decode(t, &stored)
	if stored.ID == "" || stored.Kind != "openrouter_api_key" {
		t.Fatalf("carol's key was stored as %+v", stored)
	}
	answers = append(answers, r,
		carol.must(http.StatusOK, http.MethodPost, card(carol), map[string]any{"secret": stored.ID}))

	for _, c := range []struct {
		p     *person
		state string
	}{{alice, "ok"}, {carol, "ok"}, {bob, "missing"}} {
		var view struct {
			Applies  bool   `json:"applies"`
			State    string `json:"state"`
			Provider string `json:"provider"`
		}
		r := c.p.must(http.StatusOK, http.MethodGet, card(c.p), nil)
		r.decode(t, &view)
		answers = append(answers, r)
		if !view.Applies || view.Provider != "openrouter" || view.State != c.state {
			t.Fatalf("the OpenRouter key card for %s says %+v, want state %s", c.p.email, view, c.state)
		}
	}

	// The model picker's catalogue, fetched with alice's key, and her key's
	// figures, with the masked label OpenRouter sends never passed on.
	var catalog struct {
		Models []struct {
			Slug string `json:"slug"`
		} `json:"models"`
	}
	r = alice.must(http.StatusOK, http.MethodGet,
		fmt.Sprintf("/api/openrouter/models?project_idx=%d", alice.project()), nil)
	r.decode(t, &catalog)
	answers = append(answers, r)
	if len(catalog.Models) != 2 || (catalog.Models[0].Slug != fakeModel && catalog.Models[1].Slug != fakeModel) {
		t.Fatalf("the catalogue alice sees is %s", r)
	}
	for _, p := range []*person{alice, carol, bob} {
		var figures struct {
			HasKey    bool     `json:"has_key"`
			Remaining *float64 `json:"limit_remaining"`
		}
		r := p.must(http.StatusOK, http.MethodGet, "/api/openrouter/key", nil)
		r.decode(t, &figures)
		answers = append(answers, r)
		want := p != bob
		if figures.HasKey != want || want && (figures.Remaining == nil || *figures.Remaining != 23.75) {
			t.Fatalf("%s's key figures: %s", p.email, r)
		}
		for _, key := range []string{s.aliceKey, s.carolKey} {
			if strings.Contains(string(r.body), maskedLabel(key)) || strings.Contains(string(r.body), key[:14]) {
				t.Fatalf("%s's key figures pass on OpenRouter's masked label: %s", p.email, r)
			}
		}
	}
	for _, a := range answers {
		if hits := found(a.body, needles); len(hits) > 0 {
			t.Fatalf("an answer of the hub's holds %v: %s", hits, a)
		}
	}
	for _, c := range s.fake.seen() {
		switch c.Path {
		case "/api/v1/key":
			if c.Auth != "Bearer "+s.aliceKey && c.Auth != "Bearer "+s.carolKey {
				t.Fatalf("the key status was asked with something other than the asker's key: %+v", c)
			}
		case "/api/v1/models":
			if c.Auth != "Bearer "+s.aliceKey && c.Auth != "" {
				t.Fatalf("the catalogue was asked for with someone else's key: %+v", c)
			}
		default:
			t.Fatalf("the stand-in was asked for %s %s before any run", c.Method, c.Path)
		}
	}
}

// relaySession is a model relay session the hub minted for one of the
// project's runs: whom it charges, and the run it serves.
type relaySession struct {
	payer, run string
}

// relaySessions are the relay sessions minted for the project, by session
// id, as the hub's audit trail records each one minted. Not from
// proxy_sessions: the leader retires a closed session's record within a
// minute, which can be before a run's calls are checked.
func (s *scene) relaySessions() map[string]relaySession {
	out := map[string]relaySession{}
	for _, r := range s.query(s.controlPlane(),
		`SELECT entity_id, payload FROM audit_events WHERE event_type = 'model_relay.session.minted'`) {
		var ev struct {
			Project string `json:"project"`
			Payer   string `json:"payer"`
			RunID   string `json:"run_id"`
		}
		if json.Unmarshal([]byte(r[1]), &ev) != nil || ev.Project != s.proj {
			continue
		}
		out[r[0]] = relaySession{payer: ev.Payer, run: ev.RunID}
	}
	return out
}

// runsOf is the runs relayed for email, and the SQL placeholders that name
// them in an IN list.
func (s *scene) runsOf(email string) ([]any, string) {
	var runs []any
	for _, sess := range s.relaySessions() {
		if sess.payer == email && sess.run != "" {
			runs = append(runs, sess.run)
		}
	}
	if len(runs) == 0 {
		s.t.Fatalf("the hub minted no relay session for a run of %s's", email)
	}
	return runs, strings.TrimSuffix(strings.Repeat("?,", len(runs)), ",")
}

// whose names the key an Authorization header presents, without printing
// any of it.
func (s *scene) whose(auth string) string {
	for name, key := range s.keys() {
		if auth == "Bearer "+key {
			return name
		}
	}
	switch {
	case auth == "":
		return "no key"
	case strings.Contains(auth, "cloop_relay_"):
		return "a relay session token"
	}
	return "something that is nobody's key"
}

// sessionInUA is the relay session a relayed request's User-Agent names.
var sessionInUA = regexp.MustCompile(`^cloop-model-relay/\S+ \(session ([^)\s]+)\)$`)

// checkRelayed fails unless every chat completions request in calls carried
// key and came through the hub's relay, on a session minted for a run acting
// for email.
func (s *scene) checkRelayed(calls []fakeCall, key, email string) {
	t := s.t
	sessions := s.relaySessions()
	if len(calls) == 0 {
		t.Fatal("no chat completions request reached the stand-in")
	}
	for i, c := range calls {
		if c.Auth != "Bearer "+key {
			t.Fatalf("request %d (task %d) presented %s, not %s's key", i+1, c.TaskID, s.whose(c.Auth), email)
		}
		m := sessionInUA.FindStringSubmatch(c.UserAgent)
		if m == nil {
			t.Fatalf("request %d (task %d) did not come through the hub's relay: User-Agent %q", i+1, c.TaskID,
				c.UserAgent)
		}
		if sess, ok := sessions[m[1]]; !ok || sess.payer != email {
			t.Fatalf("request %d came through relay session %s, which charges %q, not %s (sessions: %v)", i+1,
				m[1], sess.payer, email, sessions)
		}
		if c.Model != fakeModel {
			t.Fatalf("request %d asked for model %q, want the project's %s", i+1, c.Model, fakeModel)
		}
	}
}

// aliceRun: alice's run completes two tasks through OpenRouter on the device,
// spending her key, which the workload never holds; each generation is
// charged once.
func (s *scene) aliceRun() {
	t := s.t
	alice := s.person(aliceEmail)
	holdID := s.addTask(alice, "Write the welcome line "+markHold)
	limitID := s.addTask(alice, "Write the closing line "+mark429)
	if r := s.startRun(alice); r.status != http.StatusOK {
		t.Fatalf("alice could not start the run: %s", r)
	}
	select {
	case <-s.fake.holding:
	case <-time.After(3 * time.Minute):
		t.Fatalf("the run's first call never reached the stand-in; it saw %+v", s.fake.seen())
	}

	// The workload, while its call is held.
	s.checkLiveWorkload()
	s.fake.releaseHeld()
	for _, id := range []int{holdID, limitID} {
		if tk := s.waitTask(alice, id, 3*time.Minute, "done"); tk.Status != "done" {
			t.Fatalf("task %d: %+v", id, tk)
		}
	}
	s.waitIdle(alice)

	calls := chats(s.fake.seen())
	s.checkRelayed(calls, s.aliceKey, aliceEmail)
	var held, limited, retried bool
	for _, c := range calls {
		switch {
		case c.TaskID == holdID && c.Status == http.StatusOK:
			held = c.Stream
		case c.TaskID == limitID && c.Status == http.StatusTooManyRequests:
			limited = true
		case c.TaskID == limitID && c.Status == http.StatusOK:
			retried = limited
		}
	}
	if !held || !limited || !retried {
		t.Fatalf("want task %d's call streamed, and task %d's limited once and then served (streamed %v, "+
			"limited %v, then served %v)", holdID, limitID, held, limited, retried)
	}
	s.checkSpend(calls, aliceEmail)
	s.checkDeviceRecords(holdID, limitID)
}

// checkLiveWorkload reads the running workload: every process in the device's
// work root, and the agent above them. Their environments name the relay and
// carry its session token, and no key; no process holds a key in its
// environment or arguments, and no file the workload can read does.
func (s *scene) checkLiveWorkload() {
	t := s.t
	needles := needlesFor(s.keys())
	var runEnv map[string]string
	pids := s.workloadPIDs()
	for _, pid := range pids {
		if env := environ(pid); env["CLOOP_OPENROUTER_RELAY_TOKEN"] != "" {
			runEnv = env
		}
	}
	if runEnv == nil {
		t.Fatalf("no process in the device's work root carries the relay's session token (processes %v)", pids)
	}
	wantURL := fmt.Sprintf("https://127.0.0.1:%d/_openrouter/api/v1", s.gpPort)
	if got := runEnv["CLOOP_OPENROUTER_RELAY_URL"]; got != wantURL {
		t.Fatalf("the run is pointed at %q, want the relay at %s", got, wantURL)
	}
	if !strings.HasPrefix(runEnv["CLOOP_OPENROUTER_RELAY_TOKEN"], "cloop_relay_") {
		t.Fatal("the run's relay token is not a relay session token")
	}
	if !strings.Contains(runEnv["CLOOP_OPENROUTER_RELAY_CA"], "BEGIN CERTIFICATE") {
		t.Fatal("the run was not given the hub's CA for the relay")
	}
	for _, k := range []string{"OPENROUTER_API_KEY", "CLOOP_OPENROUTER_API_KEY", "CLOOP_OPENROUTER_BASE_URL"} {
		if v, ok := runEnv[k]; ok && v != "" {
			t.Fatalf("the run's environment sets %s", k)
		}
	}
	if s.agent != nil && s.agent.Process != nil {
		pids = append(pids, s.agent.Process.Pid)
	}
	for _, pid := range pids {
		for _, f := range []string{"environ", "cmdline"} {
			data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), f))
			if err != nil {
				continue
			}
			if hits := found(data, needles); len(hits) > 0 {
				t.Fatalf("/proc/%d/%s holds %v", pid, f, hits)
			}
		}
	}
	dirs := []string{s.devRoot, s.devHome}
	if d := runEnv["CLOOP_LEASE_DIR"]; d != "" {
		dirs = append(dirs, d)
	}
	total := 0
	for _, d := range dirs {
		n, hits := searchTree(t, d, needles)
		if len(hits) > 0 {
			t.Fatalf("the workload's files hold a key:\n%s", strings.Join(hits, "\n"))
		}
		total += n
	}
	if total == 0 {
		t.Fatalf("found no file of the workload's to search in %v", dirs)
	}
	t.Logf("the live workload: %d processes and %d files, no key", len(pids), total)
}

// checkSpend: every generation the stand-in billed in calls is on the usage
// ledger once, with the cost OpenRouter reported, and nothing else is; email's
// daily spend counter and the project's cost ledger rose by the same amount.
func (s *scene) checkSpend(calls []fakeCall, email string) {
	t := s.t
	want := billed(calls)
	if len(want) == 0 {
		t.Fatal("the stand-in billed nothing")
	}
	var wantSum float64
	for _, c := range want {
		v, _ := strconv.ParseFloat(c, 64)
		wantSum += v
	}
	// Every relayed response's usage is written by a goroutine of its own:
	// wait for as many events as generations, then a moment more for any
	// that should not be there.
	runs, in := s.runsOf(email)
	read := func() []float64 {
		var out []float64
		for _, r := range s.query(s.controlPlane(), `SELECT quantity FROM usage_events
			WHERE project = ? AND kind = 'model_cost_usd' AND run_id IN (`+in+`)`, append([]any{s.proj}, runs...)...) {
			v, _ := strconv.ParseFloat(r[0], 64)
			out = append(out, v)
		}
		sort.Float64s(out)
		return out
	}
	s.waitFor("the relayed spend to reach the usage ledger", 30*time.Second, func() bool {
		return len(read()) >= len(want)
	})
	time.Sleep(time.Second)
	costs := read()
	wantCosts := make([]float64, len(want))
	for i, c := range want {
		wantCosts[i], _ = strconv.ParseFloat(c, 64)
	}
	sort.Float64s(wantCosts)
	if fmt.Sprint(costs) != fmt.Sprint(wantCosts) {
		t.Fatalf("the usage ledger holds model costs %v for %s's runs; OpenRouter billed %v", costs, email,
			wantCosts)
	}
	// Only the relay measured it: the run's own report is never counted on
	// top, nor any other source.
	for _, r := range s.query(s.controlPlane(), `SELECT source, kind, COUNT(*), SUM(quantity) FROM usage_events
		WHERE project = ? AND kind IN ('model_cost_usd', 'model_tokens') GROUP BY source, kind`, s.proj) {
		if r[0] != "model_relay" {
			t.Fatalf("the usage ledger also books %s %s for the project from %q: %v", r[2], r[1], r[0], r)
		}
	}
	tokens := s.query(s.controlPlane(), `SELECT quantity FROM usage_events WHERE project = ? AND kind = 'model_tokens'
		AND run_id IN (`+in+`)`, append([]any{s.proj}, runs...)...)
	if len(tokens) != len(want) {
		t.Fatalf("the usage ledger holds %d token events for %s's runs, want one per generation (%d)", len(tokens),
			email, len(want))
	}
	for _, r := range tokens {
		if v, _ := strconv.ParseFloat(r[0], 64); v != fakePromptTokens+fakeCompletionTokens {
			t.Fatalf("a generation's tokens are booked as %s, want %d", r[0], fakePromptTokens+fakeCompletionTokens)
		}
	}

	// The person's daily spend, which the relay holds each call to, and the
	// project's cost ledger: the run's own rows with any correction the relay
	// adds when it settles the run. Both are read until they come to the
	// billed total or a short while passes, then held to it, so a ledger that
	// books a call twice is caught once its second row lands.
	sum := func(path, q string) float64 {
		rows, err := tryQuery(path, q, email)
		if err != nil || len(rows) != 1 {
			return -1
		}
		v, _ := strconv.ParseFloat(rows[0][0], 64)
		return v
	}
	counter := func() float64 {
		return sum(s.controlPlane(), `SELECT COALESCE(SUM(value), 0) FROM quota_counters
			WHERE identity = ? AND resource = 'daily_cost_usd'`)
	}
	ledger := func() float64 {
		return sum(s.projectDB(), `SELECT COALESCE(SUM(estimated_usd), 0) FROM costs WHERE identity = ?`)
	}
	s.eventually(30*time.Second, func() bool {
		return math.Abs(counter()-wantSum) <= 1e-9 && math.Abs(ledger()-wantSum) <= 1e-9
	})
	time.Sleep(time.Second)
	if v := counter(); math.Abs(v-wantSum) > 1e-9 {
		t.Fatalf("%s's daily spend counter holds $%v, want what OpenRouter billed for their runs, $%v", email, v,
			wantSum)
	}
	if v := ledger(); math.Abs(v-wantSum) > 1e-9 {
		rows := s.query(s.projectDB(), `SELECT task_id, task_title, provider, model, estimated_usd FROM costs`)
		t.Fatalf("the project's cost ledger holds $%v for %s, want $%v: %v", v, email, wantSum, rows)
	}
	t.Logf("%s: %d generation(s), $%.6f, booked once on the usage ledger, their daily counter and the "+
		"project's cost ledger", email, len(want), wantSum)
}

// outOfCredits: a task the stand-in answers 402 fails with the reason and
// what to do about it. It is not done, the call is not retried, and nothing is
// charged for it.
func (s *scene) outOfCredits() {
	t := s.t
	alice := s.person(aliceEmail)
	before := len(s.fake.seen())
	id := s.addTask(alice, "Write the footer line "+mark402)
	if r := s.startRun(alice); r.status != http.StatusOK {
		t.Fatalf("alice could not start the run: %s", r)
	}
	s.waitTask(alice, id, 3*time.Minute, "failed")
	s.waitIdle(alice)
	tk := s.taskByID(alice, id)
	if tk.Status == "done" {
		t.Fatal("a task OpenRouter refused for credit is marked done")
	}
	reason := tk.Result
	for _, a := range tk.Annotations {
		if strings.Contains(a.Text, "failed") {
			reason += "\n" + a.Text
		}
	}
	for _, want := range []string{"out of credits", "HTTP 402", "openrouter.ai/settings/credits"} {
		if !strings.Contains(reason, want) {
			t.Fatalf("task %d failed without saying %q: %q", id, want, reason)
		}
	}
	var refused int
	for _, c := range chats(s.fake.seen()[before:]) {
		if c.TaskID != id {
			continue
		}
		if c.Status != http.StatusPaymentRequired {
			t.Fatalf("task %d's call was answered %d", id, c.Status)
		}
		refused++
	}
	if refused != 1 {
		t.Fatalf("task %d's call reached OpenRouter %d times; a 402 is not retried", id, refused)
	}
	s.checkRelayed(chats(s.fake.seen()[before:]), s.aliceKey, aliceEmail)
	// The refused call is charged nothing: the project's model spend on the
	// usage ledger is still exactly what OpenRouter billed.
	s.checkLedgerMatchesUpstream()
	s.checkDeviceRecords(id)
	t.Logf("task %d failed, and says why: %s", id, strings.TrimSpace(reason))
}

// checkLedgerMatchesUpstream fails unless the project's model spend on the
// usage ledger is, generation for generation, what the stand-in billed: every
// billed generation once, and nothing it did not bill.
func (s *scene) checkLedgerMatchesUpstream() {
	t := s.t
	want := billed(s.fake.seen())
	wantCosts := make([]float64, len(want))
	for i, c := range want {
		wantCosts[i], _ = strconv.ParseFloat(c, 64)
	}
	sort.Float64s(wantCosts)
	read := func() []float64 {
		var out []float64
		for _, r := range s.query(s.controlPlane(),
			`SELECT quantity FROM usage_events WHERE project = ? AND kind = 'model_cost_usd'`, s.proj) {
			v, _ := strconv.ParseFloat(r[0], 64)
			out = append(out, v)
		}
		sort.Float64s(out)
		return out
	}
	s.waitFor("the relayed spend to reach the usage ledger", 30*time.Second, func() bool {
		return len(read()) >= len(wantCosts)
	})
	time.Sleep(time.Second)
	if costs := read(); fmt.Sprint(costs) != fmt.Sprint(wantCosts) {
		t.Fatalf("the usage ledger holds model costs %v for the project; OpenRouter billed %v", costs, wantCosts)
	}
}

// carolRun: carol's run spends carol's key, and never alice's. alice, who
// keeps the project, has its runs take two tasks at a time, which they call
// OpenRouter for without streaming; and a run in parallel books its spend
// through the relay's account alone, which must still come to each generation
// once.
func (s *scene) carolRun() {
	t := s.t
	alice, carol := s.person(aliceEmail), s.person(carolEmail)
	alice.must(http.StatusOK, http.MethodPost, fmt.Sprintf("/api/options/toggle?project_idx=%d", alice.project()),
		map[string]any{"flag": "parallel", "value": true})
	alice.must(http.StatusOK, http.MethodPost, fmt.Sprintf("/api/options/max-parallel?project_idx=%d", alice.project()),
		map[string]any{"value": 2})
	before := len(s.fake.seen())
	ids := []int{s.addTask(carol, "Write the opening hours line"), s.addTask(carol, "Write the address line")}
	if r := s.startRun(carol); r.status != http.StatusOK {
		t.Fatalf("carol could not start the run: %s", r)
	}
	for _, id := range ids {
		s.waitTask(carol, id, 3*time.Minute, "done")
	}
	s.waitIdle(carol)
	calls := chats(s.fake.seen()[before:])
	s.checkRelayed(calls, s.carolKey, carolEmail)
	served := map[int]bool{}
	for _, c := range calls {
		if c.TaskID > 0 && c.Stream {
			t.Fatalf("task %d's call was streamed; a parallel run's are not", c.TaskID)
		}
		served[c.TaskID] = served[c.TaskID] || c.Status == http.StatusOK
	}
	for _, id := range ids {
		if !served[id] {
			t.Fatalf("task %d was never answered: %+v", id, calls)
		}
	}
	s.checkSpend(calls, carolEmail)
	s.checkDeviceRecords(ids...)
}

// checkDeviceRecords reads the device's copy of the project, where the run
// keeps its history and its log of provider calls: each of tasks has a
// provider call recorded, and no row of either holds a key.
func (s *scene) checkDeviceRecords(tasks ...int) {
	t := s.t
	needles := needlesFor(s.keys())
	dbs := s.deviceDatabases()
	if len(dbs) == 0 {
		t.Fatal("the device kept no copy of the project's database")
	}
	recorded := map[string]bool{}
	for _, db := range dbs {
		for _, table := range []string{"provider_calls", "events"} {
			if _, hits := s.searchRows(db, table, needles); len(hits) > 0 {
				t.Fatalf("%s", strings.Join(hits, "\n"))
			}
		}
		// A call that failed is recorded with its error, and no provider.
		for _, r := range s.query(db, `SELECT task_id FROM provider_calls`) {
			recorded[r[0]] = true
		}
	}
	for _, id := range tasks {
		if !recorded[strconv.Itoa(id)] {
			t.Fatalf("the run recorded no provider call for task %d in %v (calls for tasks %v)", id, dbs, recorded)
		}
	}
}

// noKeyRefused: bob and the administrator have no key of their own; alice's
// and carol's are granted to the project, and count for their runs alone. A
// run either of them starts is refused before anything is dispatched.
func (s *scene) noKeyRefused() {
	t := s.t
	bob, admin := s.person(bobEmail), s.person(adminEmail)
	needles := needlesFor(s.keys())
	upstream := len(s.fake.seen())
	sessions := s.count(s.controlPlane(), `SELECT COUNT(*) FROM executor_sessions`)
	relays := len(s.relaySessions())
	if sessions <= 0 || relays == 0 {
		t.Fatalf("the earlier runs left no record to compare with: %d executor sessions, %d relay sessions",
			sessions, relays)
	}
	id := s.addTask(bob, "Write the delivery line")
	for _, p := range []*person{bob, admin} {
		r := s.startRun(p)
		var refusal struct {
			Code     string `json:"code"`
			Error    string `json:"error"`
			Remedy   string `json:"remediation"`
			Summary  string `json:"summary"`
			Provider string `json:"provider"`
		}
		r.decode(t, &refusal)
		if r.status != http.StatusConflict || refusal.Code != "harness_credential_missing" ||
			refusal.Provider != "openrouter" {
			t.Fatalf("%s started a run with no OpenRouter key of their own: %s", p.email, r)
		}
		if !strings.Contains(refusal.Summary+refusal.Error, "OpenRouter key") {
			t.Fatalf("the refusal does not say what is missing: %s", r)
		}
		if hits := found(r.body, needles); len(hits) > 0 ||
			strings.Contains(string(r.body), "carol-openrouter") {
			t.Fatalf("the refusal names another person's key (%v): %s", hits, r)
		}
		t.Logf("%s: %s", p.email, refusal.Summary)
	}
	// Nothing was dispatched: no executor session, no relay session, no
	// request upstream, and the task never started.
	time.Sleep(2 * time.Second)
	if got := s.count(s.controlPlane(), `SELECT COUNT(*) FROM executor_sessions`); got != sessions {
		t.Fatalf("a refused run reached the device: %d executor sessions, %d before", got, sessions)
	}
	if got := len(s.relaySessions()); got != relays {
		t.Fatalf("a refused run was given a relay session: %d, %d before", got, relays)
	}
	if got := len(s.fake.seen()); got != upstream {
		t.Fatalf("a refused run reached OpenRouter: %+v", s.fake.seen()[upstream:])
	}
	if tk := s.taskByID(bob, id); tk.Status != "pending" {
		t.Fatalf("bob's task is %s after the refusal", tk.Status)
	}
}

// nowhereElse: no key is in any file the suite's processes wrote, in the hub's
// or the agent's log, or in a row of the project's history, the provider call
// log or the hub's audit trail; and the stand-in never saw the hub's key or a
// relay token.
func (s *scene) nowhereElse() {
	t := s.t
	needles := needlesFor(s.keys())
	// The hub and the agent are stopped first, so what they hold open is
	// written out and their logs are complete.
	s.stopProcesses()
	for name, log := range map[string]string{"the hub's log": s.hubLog.String(), "the agent's log": s.agentLog.String()} {
		if hits := found([]byte(log), needles); len(hits) > 0 {
			t.Fatalf("%s holds %v", name, hits)
		}
		// CI runs the suite on a build with the race detector, whose reports
		// go to the processes' output: the hub's, the agent's, and through
		// the agent the runs'.
		if i := strings.Index(log, "WARNING: DATA RACE"); i >= 0 {
			t.Fatalf("%s reports a data race:\n%s", name, log[i:min(len(log), i+6000)])
		}
	}
	files, hits := searchTree(t, s.root, needles)
	if len(hits) > 0 {
		t.Fatalf("files the suite's processes wrote hold a key:\n%s", strings.Join(hits, "\n"))
	}

	type table struct{ db, name string }
	tables := []table{{s.projectDB(), "events"}, {s.controlPlane(), "audit_events"}, {s.controlPlane(), "events"},
		{s.controlPlane(), "proxy_sessions"}, {s.controlPlane(), "usage_events"}, {s.projectDB(), "provider_calls"},
		{s.projectDB(), "costs"}}
	devices := s.deviceDatabases()
	if len(devices) == 0 {
		t.Fatal("the device kept no copy of the project's database")
	}
	for _, db := range devices {
		tables = append(tables, table{db, "provider_calls"}, table{db, "events"})
	}
	rows := map[string]int{}
	for _, tb := range tables {
		n, hits := s.searchRows(tb.db, tb.name, needles)
		if len(hits) > 0 {
			t.Fatalf("%s", strings.Join(hits, "\n"))
		}
		rows[tb.name] += n
	}
	// Each kind of record the guarantee is about holds rows, so its search
	// found something to look in. proxy_sessions is searched for whatever
	// it still holds: the leader retires a closed session's record within a
	// minute, and the trail keeps what each session was minted with.
	for _, name := range []string{"events", "audit_events", "provider_calls", "usage_events"} {
		if rows[name] == 0 {
			t.Fatalf("no %s rows to search: %v", name, rows)
		}
	}
	for i, c := range s.fake.seen() {
		if strings.Contains(c.Auth, s.hubKey) || strings.Contains(c.Auth, "cloop_relay_") {
			t.Fatalf("request %d to the stand-in presented the hub's key or a relay token", i+1)
		}
	}
	t.Logf("searched %d files, the hub's and the agent's logs, and %v rows: no key", files, rows)
	if b, err := json.Marshal(rows); err == nil {
		t.Logf("rows searched: %s", b)
	}
}

// stopProcesses stops the agent and the hub, as an operator does, and waits
// for the hub to exit.
func (s *scene) stopProcesses() {
	s.mu.Lock()
	agent, hub, done := s.agent, s.hub, s.hubDone
	s.mu.Unlock()
	if agent != nil && agent.Process != nil {
		_ = agent.Process.Signal(os.Interrupt)
	}
	if hub != nil && hub.Process != nil {
		_ = hub.Process.Signal(os.Interrupt)
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		s.t.Fatal("the hub did not exit within 30s")
	}
}
