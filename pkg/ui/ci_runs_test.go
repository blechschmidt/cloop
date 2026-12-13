package ui

// Tests for CI/CD pipelines associated with sandboxes (Task 20548): a rule
// names executors, those executors run what its pipelines start and nothing
// else, and its pipelines run their agent there and nowhere else.
//
// They drive the hub's real HTTP stack as ci_api_test.go does — a fake forge
// signs the pipeline's OIDC token, the pipeline exchanges it, then hands the
// hub a task — with a fake sandbox (sandboxStub) standing in for the executor.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/apitoken"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// ciSandboxHarness is a CI hub whose own project is bound to a fake sandbox.
type ciSandboxHarness struct {
	*ciHarness
	box *sandboxStub
}

func newCISandboxHarness(t *testing.T) *ciSandboxHarness {
	t.Helper()
	return sandboxedCIHarness(t, newCIHarness(t, ciMockProvider))
}

// ciMockProvider gives the hub's project a provider that needs no Claude
// login, so a dispatch to the fake sandbox is not refused for want of one.
func ciMockProvider(c *config.Config) { c.Provider = "mock" }

// sandboxedCIHarness binds h's project to a fresh fake sandbox.
func sandboxedCIHarness(t *testing.T, h *ciHarness) *ciSandboxHarness {
	t.Helper()
	if ps, err := state.Init(h.dir, "pipelines run here", 0); err != nil {
		t.Fatal(err)
	} else {
		ps.Plan = &pm.Plan{Goal: ps.Goal}
		if err := ps.Save(); err != nil {
			t.Fatal(err)
		}
	}
	box := newSandboxStub("ci-sandbox", func([]string) string { return "" })
	registerStub(t, box)
	if err := executor.Bind(h.dir, box.ID()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { executor.DefaultRegistry.Unbind(h.dir) })
	return &ciSandboxHarness{ciHarness: h, box: box}
}

// status reads a response's status and JSON body.
func (h *ciHarness) jsonOf(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	b, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(b, &out)
	if len(out) == 0 && len(b) > 0 {
		out["_raw"] = string(b)
	}
	return out
}

// runsExchange federates token asking for a runs session.
func (h *ciHarness) runsExchange(t *testing.T, token string) (*http.Response, ciExchangeResponse) {
	t.Helper()
	resp := h.post(t, "/api/ci/token", map[string]any{"token": token, "runs": true})
	var out ciExchangeResponse
	if resp.StatusCode == http.StatusOK {
		h.decode(t, resp, &out)
	}
	return resp, out
}

// startRun hands the hub a task with a runs session.
func (h *ciHarness) startRun(t *testing.T, sessionToken string, body map[string]any) (int, map[string]any) {
	t.Helper()
	resp := h.do(t, http.MethodPost, ciRunsPath, body, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+sessionToken)
	})
	return resp.StatusCode, h.jsonOf(t, resp)
}

func (h *ciHarness) runStatus(t *testing.T, sessionToken, id string) (int, map[string]any) {
	t.Helper()
	resp := h.do(t, http.MethodGet, ciRunsPath+"/"+id, nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+sessionToken)
	})
	return resp.StatusCode, h.jsonOf(t, resp)
}

// TestCIPipelineRunsItsAgentOnlyInItsSandbox is the feature end to end: a rule
// names a sandbox, its pipeline gets no relay, starts a run there, reads it
// back, and nobody else's work lands on the sandbox.
func TestCIPipelineRunsItsAgentOnlyInItsSandbox(t *testing.T) {
	h := newCISandboxHarness(t)

	// Naming an executor nobody restricted reserves it, which must be said.
	resp := h.post(t, "/api/ci/rules", map[string]any{"name": "deploys", "repository": "acme/tool",
		"project": h.dir, "sandboxes": []string{h.box.ID()}})
	if body := h.jsonOf(t, resp); resp.StatusCode != http.StatusConflict || body["code"] != "executor_reservation_unconfirmed" {
		t.Fatalf("unconfirmed reservation = %d %v, want 409 executor_reservation_unconfirmed", resp.StatusCode, body)
	}
	ruleID := h.addRule(t, map[string]any{"name": "deploys", "repository": "acme/tool",
		"project": h.dir, "sandboxes": []string{h.box.ID()}, "confirm_reserve": true})

	// The list shows the sandbox; the executor's access list names the rule.
	var rules ciRulesResponse
	h.decode(t, h.do(t, http.MethodGet, "/api/ci/rules", nil), &rules)
	if len(rules.Rules) != 1 || len(rules.Rules[0].Sandboxes) != 1 || rules.Rules[0].Sandboxes[0].ID != h.box.ID() {
		t.Fatalf("rules = %+v", rules.Rules)
	}
	aud := h.jsonOf(t, h.do(t, http.MethodGet, "/api/executors/"+h.box.ID()+"/audience", nil))
	members, _ := aud["members"].([]any)
	if len(members) != 1 || aud["pipelines_only"] != true {
		t.Fatalf("access list = %v", aud)
	}
	if m := members[0].(map[string]any); m["kind"] != "pipeline" || m["value"] != ruleID || m["rule_name"] != "deploys" {
		t.Fatalf("pipeline entry = %v", m)
	}

	// A person's run of the project is refused: the sandbox is reserved,
	// which is what the refusal says, since nobody can be admitted to it.
	resp = h.post(t, "/api/run", nil)
	if body := h.jsonOf(t, resp); resp.StatusCode != http.StatusForbidden || body["code"] != "executor_audience_denied" ||
		!strings.Contains(fmt.Sprint(body["error"]), "reserved for CI/CD pipelines") {
		t.Fatalf("a person's run on the reserved sandbox = %d %v, want 403 saying it is reserved", resp.StatusCode, body)
	}
	// So is anything dispatched by other means: the check is the dispatch's.
	if _, _, err := startWorkloadAs(nil, nil, "", h.dir, []string{"cloop", "run"}, nil); err == nil {
		t.Fatal("a dispatch acting for no pipeline reached the reserved sandbox")
	} else if res, ok := asPipelineReservation(err); !ok || res.Reason != pipelineRefusalReserved {
		t.Fatalf("dispatch refused with %v, want the reservation", err)
	}
	if _, err := runWorkloadEnvFor(context.Background(), h.dir, []string{"cloop", "suggest"}, nil, nil, nil); err == nil {
		t.Fatal("a dashboard model call reached the reserved sandbox")
	}
	if n := len(h.box.argvs()); n != 0 {
		t.Fatalf("refused dispatches started %d workloads", n)
	}

	// The relay workflow against this rule is told what to do instead.
	if resp, _ := h.exchange(t, h.forge.token(nil)); resp.StatusCode != http.StatusConflict {
		t.Fatalf("relay exchange for a sandboxed rule = %d, want 409", resp.StatusCode)
	}
	resp, ex := h.runsExchange(t, h.forge.token(nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("runs exchange = %d %v", resp.StatusCode, h.jsonOf(t, resp))
	}
	if ex.BaseURL != "" || len(ex.Env) != 0 || !strings.HasSuffix(ex.RunsURL, ciRunsPath) ||
		!reflect.DeepEqual(ex.Sandboxes, []string{h.box.ID()}) {
		t.Fatalf("runs session = %+v", ex)
	}
	// Its token relays nothing, and the hub's key is never sent.
	before := h.up.count()
	if r := h.relay(t, ex.Token, `{"model":"claude-sonnet-4-5","max_tokens":10,"messages":[]}`); r.StatusCode != http.StatusForbidden {
		t.Fatalf("relaying with a runs session = %d, want 403", r.StatusCode)
	}
	if h.up.count() != before {
		t.Fatal("a runs session reached the upstream")
	}

	// A run: the task lands in the project and the run in the sandbox.
	code, run := h.startRun(t, ex.Token, map[string]any{"title": "Deploy 1.2.3", "description": "Roll it out."})
	if code != http.StatusOK || run["run"] != ciRunStarted || run["executor_id"] != h.box.ID() {
		t.Fatalf("start = %d %v, want 200 started on %s", code, run, h.box.ID())
	}
	argvs := h.box.argvs()
	if len(argvs) != 1 || argvs[0][len(argvs[0])-1] != "run" {
		t.Fatalf("the sandbox was asked for %q, want one run", argvs)
	}
	taskID := int(run["task_id"].(float64))
	ps, err := state.LoadLite(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	var task *pm.Task
	for _, tk := range ps.Plan.Tasks {
		if tk.ID == taskID {
			task = tk
		}
	}
	if task == nil || task.Title != "Deploy 1.2.3" || !reflect.DeepEqual(task.Tags, []string{"ci"}) ||
		len(task.Links) != 1 || !strings.Contains(task.Links[0].URL, "/actions/runs/42") {
		t.Fatalf("the pipeline's task = %+v", task)
	}
	// The dispatch acted for the pipeline: recorded so a resume does too.
	acct := h.srv.resumeAccountFor(h.dir)
	if acct.who.pipeline != ruleID || acct.who.identity != "" || acct.unavailable != nil {
		t.Fatalf("a resume would act for %+v (unavailable %v), want pipeline %s", acct.who, acct.unavailable, ruleID)
	}

	// Read back by its own session; another session finds nothing.
	id := run["id"].(string)
	code, view := h.runStatus(t, ex.Token, id)
	if code != http.StatusOK || int(view["task_id"].(float64)) != taskID || view["status"] == "" {
		t.Fatalf("status = %d %v", code, view)
	}
	_, other := h.runsExchange(t, h.forge.token(nil))
	if code, _ := h.runStatus(t, other.Token, id); code != http.StatusNotFound {
		t.Fatalf("another session reading the run = %d, want 404", code)
	}

	// Disabling the rule stops its runs being carried on.
	if resp := h.do(t, http.MethodPut, "/api/ci/rules/"+ruleID, map[string]any{"name": "deploys",
		"repository": "acme/tool", "project": h.dir, "enabled": false}); resp.StatusCode != http.StatusOK {
		t.Fatalf("disable = %d %v", resp.StatusCode, h.jsonOf(t, resp))
	}
	if acct := h.srv.resumeAccountFor(h.dir); acct.unavailable == nil || acct.unavailable.Pipeline != ruleID {
		t.Fatalf("a resume after the rule was disabled = %+v, want refused for the pipeline", acct.unavailable)
	}
}

// TestCIPipelineRunNeedsItsSandbox: a pipeline's run lands only where its rule
// is named, on an executor that isolates from the hub's host.
func TestCIPipelineRunNeedsItsSandbox(t *testing.T) {
	h := newCISandboxHarness(t)
	other := newSandboxStub("ci-other-box", func([]string) string { return "" })
	registerStub(t, other)
	// The rule names another sandbox than the project's.
	h.addRule(t, map[string]any{"name": "elsewhere", "repository": "acme/tool", "project": h.dir,
		"sandboxes": []string{other.ID()}, "confirm_reserve": true})
	_, ex := h.runsExchange(t, h.forge.token(nil))
	if ex.Token == "" {
		t.Fatal("no runs session")
	}
	code, body := h.startRun(t, ex.Token, map[string]any{"title": "Nope"})
	if code != http.StatusForbidden || body["code"] != "pipeline_not_on_executor" {
		t.Fatalf("a run where the rule is not named = %d %v, want 403 pipeline_not_on_executor", code, body)
	}
	if ps, err := state.LoadLite(h.dir); err != nil || len(ps.Plan.Tasks) != 0 {
		t.Fatalf("a refused run left tasks behind: %v %v", ps.Plan.Tasks, err)
	}
	if n := len(h.box.argvs()) + len(other.argvs()); n != 0 {
		t.Fatalf("%d workloads started", n)
	}

	// The host executor is no sandbox.
	resp := h.post(t, "/api/ci/rules", map[string]any{"name": "host", "repository": "acme/other",
		"project": h.dir, "sandboxes": []string{executor.KindLocalProcess}, "confirm_reserve": true})
	if body := h.jsonOf(t, resp); resp.StatusCode != http.StatusConflict && resp.StatusCode != http.StatusNotFound {
		t.Fatalf("naming the host as a sandbox = %d %v, want a refusal", resp.StatusCode, body)
	}
	// A rule with sandboxes names a registered project.
	resp = h.post(t, "/api/ci/rules", map[string]any{"name": "orphan", "repository": "acme/other",
		"project": "/nowhere", "sandboxes": []string{other.ID()}, "confirm_reserve": true})
	if body := h.jsonOf(t, resp); resp.StatusCode != http.StatusBadRequest || body["code"] != "ci_rule_project_required" {
		t.Fatalf("a sandboxed rule naming no project = %d %v", resp.StatusCode, body)
	}
	// A relay session starts no runs.
	h.addRule(t, map[string]any{"name": "relay", "repository": "acme/relay"})
	_, relay := h.exchange(t, h.forge.token(map[string]any{"repository": "acme/relay"}))
	if code, body := h.startRun(t, relay.Token, map[string]any{"title": "x"}); code != http.StatusForbidden ||
		body["code"] != "ci_session_kind" {
		t.Fatalf("a run with a relay session = %d %v", code, body)
	}
	if code, _ := h.startRun(t, "cloop_ci_nope.nope", map[string]any{"title": "x"}); code != http.StatusUnauthorized {
		t.Fatalf("a run with no session = %d, want 401", code)
	}
}

// TestCIPipelineFromTheExecutorsAccessDialog: the same association, made from
// the executor's side, for a rule that runs its pipelines in sandboxes. It
// reserves the executor only when confirmed, ends the rule's sessions, keeps
// a list to people or to pipelines, and never turns a rule into one that
// relays.
func TestCIPipelineFromTheExecutorsAccessDialog(t *testing.T) {
	h := newCISandboxHarness(t)
	other := newSandboxStub("ci-dialog-other", func([]string) string { return "" })
	registerStub(t, other)
	path := "/api/executors/" + h.box.ID() + "/audience"

	// A rule whose pipelines relay is not put on an executor from here.
	relay := h.addRule(t, map[string]any{"name": "relays", "repository": "acme/relay", "project": h.dir})
	if resp := h.post(t, path, map[string]any{"kind": "pipeline", "value": relay, "reserve": true}); resp.StatusCode != http.StatusConflict {
		t.Fatalf("a relaying rule on an executor = %d, want 409", resp.StatusCode)
	}
	ruleID := h.addRule(t, map[string]any{"name": "deploys", "repository": "acme/tool", "project": h.dir,
		"sandboxes": []string{other.ID()}, "confirm_reserve": true})

	// A live runs session of the rule, which a change of sandboxes ends.
	_, runs := h.runsExchange(t, h.forge.token(nil))
	if runs.Token == "" {
		t.Fatal("no runs session")
	}
	resp := h.post(t, path, map[string]any{"kind": "pipeline", "value": ruleID})
	if body := h.jsonOf(t, resp); resp.StatusCode != http.StatusConflict || body["code"] != "executor_reservation_unconfirmed" {
		t.Fatalf("unconfirmed = %d %v", resp.StatusCode, body)
	}
	resp = h.post(t, path, map[string]any{"kind": "pipeline", "value": ruleID, "reserve": true})
	if body := h.jsonOf(t, resp); resp.StatusCode != http.StatusOK || body["pipelines_only"] != true {
		t.Fatalf("reserve = %d %v", resp.StatusCode, body)
	}
	if code, _ := h.startRun(t, runs.Token, map[string]any{"title": "x"}); code != http.StatusUnauthorized {
		t.Fatalf("the rule's runs session after its sandboxes changed = %d, want 401", code)
	}
	// Spelled as the user it is stored as, an entry is refused: pipelines
	// are put on by kind.
	if resp := h.post(t, path, map[string]any{"kind": "user", "value": authz.PipelineEntryValue(ruleID)}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("a pipeline entry spelled as a user = %d, want 400", resp.StatusCode)
	}
	if resp := h.post(t, path, map[string]any{"kind": "pipeline", "value": "0123456789abcdef01234567"}); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("an unknown rule = %d, want 404", resp.StatusCode)
	}
	// A reserved executor admits no person, and a shared one no pipeline.
	if resp := h.post(t, path, map[string]any{"kind": "group", "value": "platform"}); resp.StatusCode != http.StatusConflict {
		t.Fatalf("a person on a reserved executor = %d, want 409", resp.StatusCode)
	}
	shared := newSandboxStub("ci-dialog-shared", func([]string) string { return "" })
	registerStub(t, shared)
	db, err := statedb.Open(state.DBPath(h.dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.AddExecutorAudience(shared.ID(), "group", "platform", "t"); err != nil {
		t.Fatal(err)
	}
	if resp := h.post(t, "/api/executors/"+shared.ID()+"/audience", map[string]any{"kind": "pipeline", "value": ruleID}); resp.StatusCode != http.StatusConflict {
		t.Fatalf("a pipeline on a shared executor = %d, want 409", resp.StatusCode)
	}
	// Taking it off its executors leaves the rule running in sandboxes: an
	// executor's manager does not make its pipelines relay.
	for _, ex := range []string{h.box.ID(), other.ID()} {
		resp = h.do(t, http.MethodDelete, "/api/executors/"+ex+"/audience", map[string]any{"kind": "pipeline", "value": ruleID})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("withdraw from %s = %d %v", ex, resp.StatusCode, h.jsonOf(t, resp))
		}
	}
	if resp, _ := h.exchange(t, h.forge.token(nil)); resp.StatusCode != http.StatusConflict {
		t.Fatalf("a relay exchange for the rule with no sandbox left = %d, want 409", resp.StatusCode)
	}
	_, runs = h.runsExchange(t, h.forge.token(nil))
	if code, body := h.startRun(t, runs.Token, map[string]any{"title": "x"}); code != http.StatusForbidden ||
		body["code"] != "pipeline_not_on_executor" {
		t.Fatalf("a run of the rule with no sandbox left = %d %v", code, body)
	}
}

// TestPipelineReservationAtTheDispatch: what the dispatch primitive decides
// for each kind of list, for a person's dispatch and a pipeline's.
func TestPipelineReservationAtTheDispatch(t *testing.T) {
	h := newCISandboxHarness(t)
	db, err := statedb.Open(state.DBPath(h.dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	host := newHarnessExec("ci-host-like", executor.KindLocalProcess, executor.IsolationNone)
	box := h.box
	person := newHarnessClearance(h.dir, harnessWho{identity: "dana@example.com", personal: true}, "")
	pipeline := newHarnessClearance(h.dir, h.srv.harnessWhoForPipeline("0a1b2c"), "")

	reason := func(ex executor.Executor, c *harnessClearance) string {
		err := checkPipelineReservation(ex, c)
		if err == nil {
			return ""
		}
		res, ok := asPipelineReservation(err)
		if !ok {
			t.Fatalf("refused with %v", err)
		}
		return res.Reason
	}
	// Nobody restricted it: people use it, no pipeline does.
	if got := reason(box, person); got != "" {
		t.Errorf("person on an open executor: %q", got)
	}
	if got := reason(box, pipeline); got != pipelineRefusalNotNamed {
		t.Errorf("pipeline on an open executor: %q", got)
	}
	// Reserved for the pipeline.
	if err := db.AddExecutorPipeline(box.ID(), "0a1b2c", "t"); err != nil {
		t.Fatal(err)
	}
	if got := reason(box, person); got != pipelineRefusalReserved {
		t.Errorf("person on a reserved executor: %q", got)
	}
	if got := reason(box, pipeline); got != "" {
		t.Errorf("pipeline on its sandbox: %q", got)
	}
	// A person beside it — the API refuses that list, the dispatch holds to
	// it anyway: the person's run is the HTTP gates' to judge, and the
	// pipeline is refused, since the person's runs would carry its tasks out.
	if err := db.AddExecutorAudience(box.ID(), "user", "dana@example.com", "t"); err != nil {
		t.Fatal(err)
	}
	if got := reason(box, person); got != "" {
		t.Errorf("person on a shared executor: %q", got)
	}
	if got := reason(box, pipeline); got != pipelineRefusalShared {
		t.Errorf("pipeline on a shared executor: %q", got)
	}
	// The host executor is never a pipeline's sandbox, named or not.
	if err := db.AddExecutorPipeline(host.ID(), "0a1b2c", "t"); err != nil {
		t.Fatal(err)
	}
	if got := reason(host, pipeline); got != pipelineRefusalHost {
		t.Errorf("pipeline on the host: %q", got)
	}
}

// TestAnAccessListEntryThisBuildCannotReadStillRestricts: a row of a kind a
// newer build wrote keeps the executor closed instead of being dropped.
func TestAnAccessListEntryThisBuildCannotReadStillRestricts(t *testing.T) {
	members := audienceMembers([]statedb.ExecutorAudienceEntry{{ExecutorID: "e", Kind: "workload", Value: "x"}})
	if len(members) != 1 {
		t.Fatalf("members = %+v, want the unreadable row kept", members)
	}
	if authz.Admits(members, &authz.Subject{Sub: "x", Email: "x@example.com"}) {
		t.Error("an unreadable row admitted somebody")
	}
	if pipelineOnly(members) {
		t.Error("an unreadable row counted as a pipeline")
	}
}

// TestARunsSessionIsNotRestoredAcrossAChangeOfKind: a session restored by a
// hub process that did not mint it is held to whether its rule has sandboxes
// now.
func TestARunsSessionIsNotRestoredAcrossAChangeOfKind(t *testing.T) {
	h := sandboxedCIHarness(t, newDurableCI(t, ciMockProvider).ciHarness)
	ruleID := h.addRule(t, map[string]any{"name": "deploys", "repository": "acme/tool", "project": h.dir,
		"sandboxes": []string{h.box.ID()}, "confirm_reserve": true})
	svc, err := h.srv.ciSvc()
	if err != nil {
		t.Fatal(err)
	}
	_, ex := h.runsExchange(t, h.forge.token(nil))
	db, err := statedb.Open(state.DBPath(h.dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	row, err := db.GetCISession(ex.SessionID)
	if err != nil {
		t.Fatalf("the runs session was not recorded: %v", err)
	}
	rec, _, err := ciRecordOf(row)
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Policy.RunsOnly || len(rec.Policy.Models) != 0 {
		t.Fatalf("a runs session's policy = %+v, want runs only and no models", rec.Policy)
	}
	if _, _, why := h.srv.holdCISessionToRule(svc, rec); why != "" {
		t.Fatalf("restoring a runs session of a sandboxed rule refused: %s", why)
	}
	// Taken off its executors, the rule still runs its pipelines in
	// sandboxes: the kind is the rule's, and only its editor changes it.
	if _, err := db.SetPipelineSandboxes(ruleID, []string{}, "t"); err != nil {
		t.Fatal(err)
	}
	if _, _, why := h.srv.holdCISessionToRule(svc, rec); why != "" {
		t.Fatalf("a runs session of a rule still running in sandboxes refused: %s", why)
	}
	// Made to relay again, the rule has no runs session to restore.
	resp := h.do(t, http.MethodPut, "/api/ci/rules/"+ruleID, map[string]any{"name": "deploys",
		"repository": "acme/tool", "project": h.dir, "sandboxes": []string{}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("make the rule relay = %d %v", resp.StatusCode, h.jsonOf(t, resp))
	}
	if _, _, why := h.srv.holdCISessionToRule(svc, rec); why == "" {
		t.Fatal("a runs session was restored for a rule whose pipelines relay")
	}
}

// TestCIPipelineRunsNeedNoAnthropicCredential: a hub with no Anthropic
// credential refuses the pipelines that relay, and serves those whose rule
// names sandboxes, which run on the project's own credentials.
func TestCIPipelineRunsNeedNoAnthropicCredential(t *testing.T) {
	h := sandboxedCIHarness(t, newCIHarness(t, ciMockProvider, func(c *config.Config) {
		c.Anthropic.APIKey = ""
		c.UI.CI.UpstreamAuthToken = ""
	}))
	h.addRule(t, map[string]any{"name": "relays", "repository": "acme/relay"})
	if resp, _ := h.exchange(t, h.forge.token(map[string]any{"repository": "acme/relay"})); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("a relaying pipeline on a hub with no credential = %d, want 503", resp.StatusCode)
	}
	h.addRule(t, map[string]any{"name": "sandboxed", "repository": "acme/tool", "project": h.dir,
		"sandboxes": []string{h.box.ID()}, "confirm_reserve": true})
	resp, ex := h.runsExchange(t, h.forge.token(nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("a sandboxed pipeline on a hub with no credential = %d %v", resp.StatusCode, h.jsonOf(t, resp))
	}
	if code, run := h.startRun(t, ex.Token, map[string]any{"title": "Build it"}); code != http.StatusOK || run["run"] != ciRunStarted {
		t.Fatalf("its run = %d %v", code, run)
	}
}

// TestARuleEditorCannotOpenAReservedExecutor: whoever edits a rule must manage
// each executor whose list the edit changes, taking the rule off one as much
// as putting it on; and taking it off the last entry of an executor's list,
// which opens it to everyone, is confirmed.
func TestARuleEditorCannotOpenAReservedExecutor(t *testing.T) {
	h := newCISandboxHarness(t)
	ruleID := h.addRule(t, map[string]any{"name": "deploys", "repository": "acme/tool", "project": h.dir,
		"sandboxes": []string{h.box.ID()}, "confirm_reserve": true})
	mgr, err := h.srv.tokenManager()
	if err != nil {
		t.Fatal(err)
	}
	// A maintainer may edit rules (secret.grant) and may not manage executors.
	minted, err := mgr.Mint(apitoken.MintOptions{Name: "ci-admin", Roles: []string{"maintainer"},
		CreatedBy: "test", MintedUnder: apitoken.MintedByOperator})
	if err != nil {
		t.Fatal(err)
	}
	asMaintainer := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+minted.Plaintext) }
	clear := map[string]any{"name": "deploys", "repository": "acme/tool", "project": h.dir, "sandboxes": []string{},
		"confirm_open": true}
	resp := h.do(t, http.MethodPut, "/api/ci/rules/"+ruleID, clear, asMaintainer)
	if body := h.jsonOf(t, resp); resp.StatusCode != http.StatusForbidden || body["code"] != "executor_manage_denied" {
		t.Fatalf("a maintainer clearing the rule's sandboxes = %d %v, want 403 executor_manage_denied", resp.StatusCode, body)
	}
	if aud := h.jsonOf(t, h.do(t, http.MethodGet, "/api/executors/"+h.box.ID()+"/audience", nil)); aud["pipelines_only"] != true {
		t.Fatalf("the executor after a refused edit = %v", aud)
	}
	// The hub's operator may, once they confirm the executor opens.
	delete(clear, "confirm_open")
	resp = h.do(t, http.MethodPut, "/api/ci/rules/"+ruleID, clear)
	if body := h.jsonOf(t, resp); resp.StatusCode != http.StatusConflict || body["code"] != "executor_opening_unconfirmed" {
		t.Fatalf("opening the executor unconfirmed = %d %v", resp.StatusCode, body)
	}
	clear["confirm_open"] = true
	if resp := h.do(t, http.MethodPut, "/api/ci/rules/"+ruleID, clear); resp.StatusCode != http.StatusOK {
		t.Fatalf("opening the executor confirmed = %d %v", resp.StatusCode, h.jsonOf(t, resp))
	}
	// And a rule with no sandbox left relays again: its editor said so.
	if resp, _ := h.exchange(t, h.forge.token(nil)); resp.StatusCode != http.StatusOK {
		t.Fatalf("the relay exchange of a rule with its sandboxes cleared = %d", resp.StatusCode)
	}
}

// TestAReservedExecutorCanBeBoundByItsManager: a pipeline's project has to be
// bound to its sandbox, which admits no person; the executor's managers may
// bind it, since a binding runs nothing.
func TestAReservedExecutorCanBeBoundByItsManager(t *testing.T) {
	h := newCISandboxHarness(t)
	executor.DefaultRegistry.Unbind(h.dir)
	db, err := statedb.Open(state.DBPath(h.dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.UpsertExecutor(statedb.ExecutorRow{ID: h.box.ID(), Name: "sandbox", Kind: executor.KindContainer}); err != nil {
		t.Fatal(err)
	}
	h.addRule(t, map[string]any{"name": "deploys", "repository": "acme/tool", "project": h.dir,
		"sandboxes": []string{h.box.ID()}, "confirm_reserve": true})
	resp := h.post(t, "/api/projects/0/executor", map[string]any{"executor_id": h.box.ID()})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("its manager binding the project to the reserved executor = %d %v", resp.StatusCode, h.jsonOf(t, resp))
	}
	// Binding ran nothing, and a run of the project is still refused.
	if resp := h.post(t, "/api/run", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a run after the binding = %d, want 403", resp.StatusCode)
	}
}

// TestAReproductionNeverLandsOnAReservedExecutor: a reproduction dispatches by
// executor.Run, past the two primitives, and checks the reservation itself;
// it never falls back onto an executor with an access list either.
func TestAReproductionNeverLandsOnAReservedExecutor(t *testing.T) {
	h := newCISandboxHarness(t)
	h.box.shares = false // a fresh checkout, as a reproduction needs
	h.addRule(t, map[string]any{"name": "deploys", "repository": "acme/tool", "project": h.dir,
		"sandboxes": []string{h.box.ID()}, "confirm_reserve": true})
	runner := &reproduceRunner{}
	if _, err := runner.run(context.Background(), runSpec{ProjectDir: h.dir}); err == nil {
		t.Fatal("a reproduction of a project bound to a reserved executor was dispatched")
	} else if res, ok := asPipelineReservation(err); !ok || res.Reason != pipelineRefusalReserved {
		t.Fatalf("refused with %v, want the reservation", err)
	}
	if n := len(h.box.argvs()); n != 0 {
		t.Fatalf("%d workloads started", n)
	}
	// Bound to the host instead, it does not borrow the reserved sandbox.
	executor.DefaultRegistry.Unbind(h.dir)
	if ex, err := resolveIsolatingExecutor(h.dir); err == nil && ex.ID() == h.box.ID() {
		t.Fatal("a reproduction fell back onto the reserved executor")
	}
}

// TestAPipelinesTaskJoinsOnlyItsRulesRun: while the project runs, a pipeline's
// task waits its turn in that run only when a pipeline of the same rule
// started it. A person's run, another rule's, or one nobody recorded would
// carry the task out for somebody else, or in a sandbox the rule never named.
func TestAPipelinesTaskJoinsOnlyItsRulesRun(t *testing.T) {
	h := newCISandboxHarness(t)
	ruleID := h.addRule(t, map[string]any{"name": "deploys", "repository": "acme/tool", "project": h.dir,
		"sandboxes": []string{h.box.ID()}, "confirm_reserve": true})
	// A run of the project is starting.
	if !h.srv.beginRunStart(h.dir) {
		t.Fatal("the project's run could not be marked starting")
	}
	run := statedb.CIRunRow{ID: "run-1", RuleID: ruleID, Project: h.dir}
	for _, c := range []struct {
		name string
		rec  *harnessInitiator
		want string
	}{
		{"a run nobody recorded", nil, ciRunRefused},
		{"a person's run", &harnessInitiator{Identity: "user:dana@example.com", Basis: actedForStarter}, ciRunRefused},
		{"another rule's run", &harnessInitiator{Pipeline: "0123456789abcdef01234567"}, ciRunRefused},
		{"the rule's own run", &harnessInitiator{Pipeline: ruleID}, ciRunJoined},
	} {
		if c.rec != nil {
			recordHarnessInitiator(h.dir, *c.rec)
		}
		if got := h.srv.decidePipelineRun(run, false); got.Decision != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got.Decision, got.Reason, c.want)
		}
	}
	if n := len(h.box.argvs()); n != 0 {
		t.Fatalf("%d workloads started beside a running run", n)
	}
}
