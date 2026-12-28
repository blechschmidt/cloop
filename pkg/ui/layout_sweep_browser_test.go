package ui

// The layout sweep: every dashboard tab and every dialog, laid out by real
// Chromium at phone, tablet and desktop widths and in dark mode, against a hub
// whose content is as long as real content gets (Task 20407).
//
// "A long X overflows the UI" kept coming back from users (Tasks 20142, 20300,
// 20351) because each fix measured the surface it touched and nothing else.
// testdata/domshim.js has no box model, so every overflow is invisible to the
// node gates; only an engine laying the page out at a real width can see one.
// So this measures all of it, in one browser, and asserts:
//
//   - the document never scrolls sideways, and a phone never has to zoom the
//     page out to fit it;
//   - no element's content overflows a box that clips it or does not scroll;
//   - every button and field can be brought fully onto the screen;
//   - the only boxes that scroll sideways are layoutScrollAllowlist's, each
//     with its reason.
//
// The dialogs come from testdata/layout_sweep_browser.js's OPENERS, which
// TestLayoutSweep_EveryDialogHasAnOpener holds against every openOverlay()
// call site, and the tabs from layoutTabs, which
// TestLayoutSweep_EveryTabIsSwept holds against every switchTab() target — so
// a new dialog or tab without an entry fails the gate on any runner, browser or
// not. The browser half skips when Chrome or node is missing, like every
// browser gate here; CI's runner has both.

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/layoutsweep"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/movegit"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/executorpool"
	"github.com/blechschmidt/cloop/pkg/feature"
	"github.com/blechschmidt/cloop/pkg/hubdoctor"
	"github.com/blechschmidt/cloop/pkg/kb"
	"github.com/blechschmidt/cloop/pkg/knowledge"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/projectmove"
	"github.com/blechschmidt/cloop/pkg/projectreaders"
	"github.com/blechschmidt/cloop/pkg/quota"
	"github.com/blechschmidt/cloop/pkg/requirements"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/blechschmidt/cloop/pkg/suggest"
	"github.com/blechschmidt/cloop/pkg/taskqueue"
	"github.com/blechschmidt/cloop/pkg/trace"
)

// The viewports, the scroll allowlist, what the probe reports and how it is
// judged are internal/layoutsweep's, shared with the documentation site
// demo's sweep (tests/demo, Task 20507): one definition of overflow for the
// dashboard and its published copy.
type (
	layoutViewport    = layoutsweep.Viewport
	layoutMeasurement = layoutsweep.Measurement
	layoutScenario    = layoutsweep.Scenario
	layoutFinding     = layoutsweep.Finding
)

// layoutViewports: every width the sweep lays the dashboard out at, from the
// narrowest phone still sold to a common desktop (layoutsweep.Viewports).
var layoutViewports = layoutsweep.Viewports

// layoutDarkViewport is where the sweep repeats every tab and dialog in the
// dark theme: the phone width this hub's own telemetry sees most.
const layoutDarkViewport = "phone-390"

// layoutScrollAllowlist is every box allowed to scroll sideways, each with its
// reason (layoutsweep.DashboardScrollAllowlist). Anything else that does is
// reported, and an entry the sweep never finds on screen fails the gate as
// stale.
var layoutScrollAllowlist = layoutsweep.DashboardScrollAllowlist

// layoutFixture holds the long strings the hub is seeded with; the driver
// waits for them to be on screen before it measures anything.
type layoutFixture struct {
	Project       string `json:"project"`
	HiddenProject string `json:"hiddenProject"`
	Goal          string `json:"goal"`
	Instructions  string `json:"instructions"`
	TaskID        int    `json:"taskID"`
	PendingTaskID int    `json:"pendingTaskID"`
	TaskTitle     string `json:"taskTitle"`
	RiskTaskTitle string `json:"riskTaskTitle"`
	Model         string `json:"model"`
	Secret        string `json:"secret"`
	Email         string `json:"email"`
	ResultMarker  string `json:"resultMarker"`
	// ResultShown is the marker as the page shows it once the result is drawn
	// as Markdown (Task 20560): character references are read.
	ResultShown      string              `json:"resultShown"`
	DeviceName       string              `json:"deviceName"`
	VirtualName      string              `json:"virtualName"`
	Image            string              `json:"image"`
	TokenName        string              `json:"tokenName"`
	Token            string              `json:"token"`
	Transcript       string              `json:"transcript"`
	TranscriptMarker string              `json:"transcriptMarker"`
	PromptMarker     string              `json:"promptMarker"`
	ReplayOutput     string              `json:"replayOutput"`
	Assistant        []map[string]string `json:"assistant"`
	DraftTitle       string              `json:"draftTitle"`
	Source           string              `json:"source"`
	// PoolName is the executor pool the Executors tab lists (Task 20486).
	PoolName string `json:"poolName"`
	// ReaderProject is the project the Overview's Readers section names, as a
	// reader of this one and as one it may read (Task 20503).
	ReaderProject string `json:"readerProject"`
	// CustomerName and NodeName are the customer the Billing tab lists and
	// the dedicated node its Billing view names (Task 20530).
	CustomerName string `json:"customerName"`
	NodeName     string `json:"nodeName"`
	// EgressSecret is the proxy-only credential the Overview's Egress proxy
	// section lists as bound, EgressSpare the one its bind dialog binds, and
	// EgressHost the destination they are presented to (Task 20542).
	EgressSecret string `json:"egressSecret"`
	EgressSpare  string `json:"egressSpare"`
	EgressHost   string `json:"egressHost"`
	// ScheduleName is the schedule the Tasks tab's Schedules section lists
	// with a refused firing and its dialog edits, and ScheduleZone the zone it
	// reads its expression in (Task 20546).
	ScheduleName string `json:"scheduleName"`
	ScheduleZone string `json:"scheduleZone"`
	// ORName is a model's display name in the OpenRouter catalog the
	// Provider & Model dialog's picker lists (Task 20551).
	ORName string `json:"orName"`
}

// The fixture's long content. Unbroken on purpose: CSS offers a line break at
// a space and after a hyphen, so a name with either wraps on its own and
// proves nothing. Underscores, paths and URLs are what real names are made of
// and what refuses to wrap.
const (
	layoutProject       = "internal_platform_observability_ingest_pipeline_rollout_2026"
	layoutHiddenProject = "internal_platform_observability_ingest_pipeline_archive_2019"
	layoutTaskTitle     = "Rework_the_executor_registry_reconciliation_loop_so_a_slow_device_never_blocks_dispatch"
	layoutRiskTaskTitle = "Pin_the_ingest_pipeline_harness_image_to_a_digest_before_the_rollout"
	layoutURL           = "https://github.com/blechschmidt/cloop/blob/main/pkg/executor/remote/reconcile_with_exponential_backoff_and_jitter_test.go#L1234-L1288"
	layoutRepoPath      = "/srv/build/workspaces/internal-platform/observability/ingest-pipeline/.cloop/worktrees/feature_reconcile_loop_rewrite_with_backpressure"
	layoutDevice        = "edge_gpu_runner_rack42_slot07_observability_ingest_bench"
	layoutVirtual       = "edge_gpu_runner_rack42_slot07_observability_ingest_gvisor_box"
	layoutImage         = "registry.internal.example.com/platform/observability/ingest-pipeline-harness@sha256:4f8b3c2a1d9e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a"
	layoutEmail         = "observability.ingest.pipeline.oncall.rotation@internal-platform.example.com"
	layoutSecret        = "observability_ingest_pipeline_deploy_key_for_internal_platform_monorepo"
	layoutResultMarker  = "reconcile_with_exponential_backoff_and_jitter_test.go"
	layoutPromptMarker  = "PROMPT_reconcile_loop_backpressure_marker"
	layoutReplayOutput  = "REPLAYED_reconcile_loop_backpressure_marker"
)

func layoutLong(parts ...string) string { return strings.Join(parts, " ") }

// sweepStrings is the content a sweep hub is seeded with: the layout sweep's
// long unbroken names here, or the hostile ones xss_browser_test.go drives the
// same tabs and dialogs with (Task 20408). Project names are directory names;
// Secret and Image are validated by the hub, so they hold what it accepts.
type sweepStrings struct {
	Project, HiddenProject, OtherProject string
	// ProjectParent is a path the selected project's directory sits under,
	// ending in "/", or empty.
	ProjectParent                                                 string
	TaskTitle, RiskTaskTitle, FailedTaskTitle, RunningTaskTitle   string
	Tag, URL, RepoPath                                            string
	Device, DeviceLabel, Virtual, Image, Email, Secret, TokenName string
	ResultMarker, PromptMarker, ReplayOutput                      string
	// Report is Markdown the done task's result goes on with (Task 20560).
	Report string
	// FeatureTitle names the features; empty leaves their default titles.
	FeatureTitle string
	// Output is a task's captured output; empty writes none.
	Output string
	// Suggestion fills a finished AI brainstorm; empty seeds none.
	Suggestion string
	// DraftTitle is what a requirement the model drafted says (Task 20462):
	// two drafts await approval in the Draft dialog, the second repeating
	// the first, so that lint has something to say of them.
	DraftTitle string
	// UserAgent is the browser the seeded telemetry claims to come from;
	// empty sends Go's own.
	UserAgent string
	// Source names a knowledge source (Task 20473) — at most 128 characters,
	// as the hub takes one — and SyncError is what its last sync said.
	Source, SyncError string
	// CustomerName names the Billing tab's customer — at most 100 characters
	// — and NodeName its dedicated node, as a controller reports it (Task
	// 20530). Empty takes the layout sweep's.
	CustomerName, NodeName string
}

var layoutSweepStrings = sweepStrings{
	Project: layoutProject, HiddenProject: layoutHiddenProject,
	OtherProject:     "billing_service_postgres_major_version_upgrade_dry_run",
	TaskTitle:        layoutTaskTitle,
	RiskTaskTitle:    layoutRiskTaskTitle,
	FailedTaskTitle:  "Backfill_the_audit_trail_for_grants_minted_before_the_checkpoint_rollout",
	RunningTaskTitle: "Write the operator runbook for draining a rack of edge GPU runners",
	Tag:              "observability_ingest_pipeline_backpressure",
	URL:              layoutURL, RepoPath: layoutRepoPath,
	Device: layoutDevice, Virtual: layoutVirtual, Image: layoutImage, Email: layoutEmail, Secret: layoutSecret,
	ResultMarker: layoutResultMarker, PromptMarker: layoutPromptMarker, ReplayOutput: layoutReplayOutput,
	Report:    markdownReport,
	TokenName: "ci_pipeline_for_" + layoutProject,
	// Lint finds "fast", and "and alert" starting a second behaviour.
	DraftTitle: "When_the_ingest_pipeline_backs_up_the_hub_shall_shed_load_fast_and_alert_the_on_call_rotation_of_" +
		layoutProject,
	Source:       "confluence_datacenter_runbooks_for_" + layoutProject,
	CustomerName: layoutCustomerName, NodeName: layoutNodeName,
	SyncError: layoutLong("list: GET", layoutURL, "answered 503 after 30s; the last page listed is in",
		layoutRepoPath),
}

// seedHubAs is seedHub sent with the User-Agent ua, when one is given.
func seedHubAs(t *testing.T, ts *httptest.Server, ua, method, path, body string) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		t.Fatalf("%s %s = %d", method, path, resp.StatusCode)
	}
}

// jsonBody marshals v for seedHub.
func jsonBody(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// seedLayoutHub builds the hub the sweep lays out: a fleet of projects, one
// selected with long everything, an enrolled device with a virtual executor,
// secrets, grants and a pending request, telemetry, quotas, a KB, a chat, the
// activity log, provider calls and a replay.
func seedLayoutHub(t *testing.T) (*httptest.Server, layoutFixture) {
	t.Helper()
	ts, _, fx := seedSweepHub(t, layoutSweepStrings)
	return ts, fx
}

// seedSweepHub builds that hub from s, returning the Server as well for a
// caller that seeds what only lives in process.
func seedSweepHub(t *testing.T, s sweepStrings) (*httptest.Server, *Server, layoutFixture) {
	t.Helper()
	t.Setenv(multiui.EnvRoot, t.TempDir())
	t.Setenv(secretbroker.EnvPassphraseKey, "layout-sweep-browser-passphrase")

	goal := layoutLong("Make the", s.Project, "the hub every team ships through:", s.URL,
		"and", s.RepoPath, "both stay green while the executor fleet doubles.")
	instructions := layoutLong("Always run the reconcile suite at", s.RepoPath,
		"before committing; the flaky test lives at", s.URL, "and must not be skipped.")
	now := time.Now()
	started := now.Add(-90 * time.Minute)
	done := now.Add(-30 * time.Minute)
	deadline := now.Add(48 * time.Hour)
	tasks := []*pm.Task{
		{ID: 1, Title: s.TaskTitle, Priority: 1, Status: pm.TaskDone,
			Description: layoutLong("Dispatch stalls when", s.Device, "stops answering. See", s.URL,
				"and the worktree at", s.RepoPath),
			Result: layoutLong("Committed a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0 to", s.RepoPath,
				"— the regression test is", s.ResultMarker, "at", s.URL) + "\n\n" + s.Report,
			Tags:      []string{s.Tag, "executor_registry"},
			StartedAt: &started, CompletedAt: &done, EstimatedMinutes: 45, ActualMinutes: 60,
			RiskScore: 8, ImpactScore: 9, Assignee: s.Email, ExternalURL: s.URL,
			Links: []pm.Link{{URL: s.URL, Label: s.TaskTitle, Kind: pm.DetectLinkKind(s.URL)}},
			// What its run read from the project's knowledge (Task 20473):
			// a passage in its prompt and a document the agent fetched.
			Citations: []pm.Citation{
				{Kind: pm.CitationInjected, Title: s.TaskTitle, URL: s.URL, Source: s.Source, SourceKind: "confluence",
					DocumentID: 1, RunID: "run_layout"},
				{Kind: pm.CitationFetched, Title: s.RiskTaskTitle, URL: s.URL, Source: s.Source, SourceKind: "jira",
					DocumentID: 2, RunID: "run_layout"},
			},
			Annotations: []pm.Annotation{{Timestamp: done, Author: s.Email,
				Text: layoutLong("Verified on", s.Device, "against", s.URL)}}},
		{ID: 2, Title: s.RiskTaskTitle, Priority: 2,
			Status: pm.TaskPending, DependsOn: []int{1}, Deadline: &deadline, EstimatedMinutes: 30,
			RiskScore: 4, ImpactScore: 6,
			Description: layoutLong("Use", s.Image, "everywhere", s.RepoPath, "references a tag.")},
		{ID: 3, Title: s.FailedTaskTitle, Priority: 3,
			Status: pm.TaskFailed, DependsOn: []int{1, 2}, StartedAt: &started,
			Description:      layoutLong("Replays", s.URL),
			Result:           layoutLong("error: open", s.RepoPath+"/.cloop/state.db: no such file or directory"),
			FailureDiagnosis: layoutLong("The worktree", s.RepoPath, "was pruned before the backfill ran.")},
		{ID: 4, Title: s.RunningTaskTitle, Priority: 2,
			Status: pm.TaskInProgress, StartedAt: &started, Description: layoutLong("Covers", s.Device)},
	}
	primary := namedProjectDir(t, s.ProjectParent+s.Project, goal)
	// A git checkout, which is what features need: the Overview offers them
	// only to a project at the top of a repository.
	if err := os.MkdirAll(filepath.Join(primary, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	ps, err := state.Load(primary)
	if err != nil {
		t.Fatal(err)
	}
	ps.Instructions = instructions
	ps.PMMode = true
	ps.Plan = &pm.Plan{Goal: goal, Tasks: tasks}
	if s.Output != "" {
		// What the task printed, which its details dialog shows.
		rel := filepath.Join(".cloop", "tasks", "1-output.md")
		if err := os.MkdirAll(filepath.Join(primary, ".cloop", "tasks"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(primary, rel), []byte(s.Output), 0o644); err != nil {
			t.Fatal(err)
		}
		tasks[0].ArtifactPath = rel
	}
	if err := ps.Save(); err != nil {
		t.Fatal(err)
	}

	others := []string{
		setupProjectDir(t, "a short goal", nil),
		namedProjectDir(t, s.OtherProject, layoutLong("Upgrade without downtime:", s.URL)),
	}
	hidden := namedProjectDir(t, s.HiddenProject, "a project this viewer no longer wants to see")
	others = append(others, hidden)

	// Features, for the Overview's panel and its dialogs.
	var title func(*feature.Meta, *state.ProjectState)
	if s.FeatureTitle != "" {
		title = func(m *feature.Meta, _ *state.ProjectState) { m.Title = s.FeatureTitle }
	}
	addFeature(t, primary, "reconcile-loop-backpressure-edge-runners", now.Add(-2*time.Hour), title)
	addFeature(t, primary, "harness-image-digest-pinning", now.Add(-time.Hour), title)

	// The device, bound to the project so the Overview draws its executor and
	// Claude credential cards.
	device := seedLayoutDevice(t, primary, s)
	if err := executor.Bind(primary, device); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { executor.DefaultRegistry.Unbind(primary) })
	// A device forwarder bound to the project (Task 20430), so the Executors
	// tab draws a forwarder card with its bindings and the Overview its
	// Forwarded devices card.
	seedLayoutForwarder(t, primary, s)

	if _, err := kb.Add(primary, s.TaskTitle, layoutLong("Runbook:", s.URL, "and", s.RepoPath),
		[]string{s.Tag}); err != nil {
		t.Fatal(err)
	}
	seedLayoutRequirements(t, primary, s)
	seedLayoutActivity(t, primary, s)
	seedLayoutReaders(t, primary, others[1])

	srv := New(primary, 0, "")
	srv.Projects = others
	// The driver's readiness waits poll the hub; the default limiter would
	// answer them with 429. Set before the listener starts, which is the
	// happens-before edge the race detector needs.
	srv.RPS, srv.Burst = 100000, 100000
	srv.chatHistories = map[string][]ChatMessage{primary: {
		{Role: "user", Content: layoutLong("why did", s.TaskTitle, "fail on", s.Device+"?"), Timestamp: done},
		{Role: "assistant", Content: layoutLong("It could not open", s.RepoPath, "— see", s.URL),
			Timestamp: done, Action: "cloop task show 3 --worktree " + s.RepoPath},
	}}
	if s.Suggestion != "" {
		// A finished brainstorm, as the Tasks tab's AI suggestions show it.
		r := &suggest.Result{Summary: s.Suggestion, Suggestions: []*suggest.Suggestion{
			{ID: 1, Title: s.Suggestion, Description: s.Suggestion, Rationale: s.Suggestion,
				Category: suggest.Category(s.Suggestion), Effort: suggest.Effort(s.Suggestion)},
			{ID: 2, Title: s.TaskTitle, Description: s.URL, Rationale: s.RepoPath},
		}}
		srv.suggestJobs = map[string]*suggestJob{primary: {gen: 1, done: true, result: r, ledger: suggest.NewLedger(r)}}
	}
	// A failing hub health check carrying the fixture's content (Task 20434):
	// Settings → Hub health draws it, and the header's indicator is lit on
	// every tab.
	srv.hubHealth.extra = []hubdoctor.Check{{ID: "sweep.fixture", Title: "Reachability of " + s.Device,
		Run: func(_ context.Context, add func(hubdoctor.Finding)) {
			add(hubdoctor.Finding{Check: "executors.health", Title: "Executor " + s.Device,
				Severity:    hubdoctor.SeverityFail,
				Message:     layoutLong("unreachable:", s.URL, "from", s.RepoPath, "for", s.TaskTitle),
				Remediation: layoutLong("Restart `cloop executor agent` on", s.Device, "or re-enroll it; see", s.URL),
				Details: map[string]any{"workspace": s.RepoPath, "contacts": []string{s.Email, s.URL},
					"image": s.Image}})
		}}}
	installQuotas(t, srv, quota.Config{Defaults: quota.Limits{quota.ResProjects: 10}})
	withControlPlaneDir(t, primary)
	seedLayoutKnowledge(t, srv, primary, s)
	// OpenRouter's catalog, for the model picker (Task 20551). Set before
	// the listener starts, like the limiter above.
	orAPI, orName := startLayoutOpenRouter(t, s)
	srv.openRouterAPI = orAPI
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	hideProjectAt(t, ts, hidden)
	seedHub(t, ts, http.MethodPut, "/api/executors/"+device+"/sandbox", jsonBody(t, map[string]any{
		"mode": "container", "engine": "docker", "runtime": "runsc", "image": s.Image, "network": "bridge"}))
	seedHub(t, ts, http.MethodPost, "/api/executors/"+device+"/virtuals", jsonBody(t, map[string]any{
		"name": s.Virtual, "spec": map[string]any{
			"sandbox": map[string]any{"mode": "container", "engine": "docker"},
			"firewall": map[string]any{"allow_public_internet": true,
				"allow_cidrs": []string{"10.20.0.0/16", "172.16.200.0/24"}, "resolvers": []string{"1.1.1.1"}}}}))
	seedHub(t, ts, http.MethodPost, "/api/secrets", jsonBody(t, map[string]any{
		"name": s.Secret, "kind": "env", "payload": `{"OBSERVABILITY_INGEST_PIPELINE_DEPLOY_KEY":"x"}`, "personal": false}))
	seedHub(t, ts, http.MethodPost, "/api/grants", jsonBody(t, map[string]any{
		"kind": "env", "secret_ref": s.Secret, "subject": "project:" + s.Project, "ttl_minutes": 1440,
		"env_keys": []string{"OBSERVABILITY_INGEST_PIPELINE_DEPLOY_KEY"}}))
	seedLayoutOpenRouterKey(t, ts, s)
	seedHub(t, ts, http.MethodPut, "/api/quotas/"+url.PathEscape(s.Email), `{"limits":{"max_projects":3}}`)
	seedHub(t, ts, http.MethodPut, "/api/config/telemetry", `{"enabled":true}`)
	seedHubAs(t, ts, s.UserAgent, http.MethodPost, "/api/telemetry", jsonBody(t, map[string]any{
		"source": "dashboard", "session": "ls0000000000000000",
		"events": []map[string]any{{"kind": "error", "seq": 1, "message": s.URL, "view": s.TaskTitle}}}))
	fileLayoutRequest(t, primary, s)
	seedLayoutPool(t, ts, s)
	seedLayoutMove(t, primary, s)
	seedLayoutBilling(t, srv, ts, primary, s)
	seedLayoutEgress(t, srv, ts, primary, s)
	egressBearer, _, egressSpare := layoutEgressNames(s)
	scheduleName := seedLayoutSchedules(t, primary, s)

	return ts, srv, layoutFixture{
		Project: s.Project, HiddenProject: s.HiddenProject, Goal: goal, Instructions: instructions,
		TaskID: 1, PendingTaskID: 2, TaskTitle: s.TaskTitle, ResultMarker: s.ResultMarker,
		ResultShown:   html.UnescapeString(s.ResultMarker),
		RiskTaskTitle: s.RiskTaskTitle, Model: "claude-opus-5-5", Secret: s.Secret, Email: s.Email,
		DeviceName: s.Device, VirtualName: s.Virtual, Image: s.Image,
		TokenName: s.TokenName, Token: "cloop_pat_" + strings.Repeat("a1b2c3d4", 8),
		Transcript: layoutLong("also cover the case where", s.Device, "drops off mid-dispatch, see",
			s.URL), TranscriptMarker: s.Device,
		PromptMarker: s.PromptMarker, ReplayOutput: s.ReplayOutput, DraftTitle: s.DraftTitle, Source: s.Source,
		PoolName: layoutPool, ReaderProject: s.OtherProject, CustomerName: orString(s.CustomerName, layoutCustomerName),
		NodeName:     orString(s.NodeName, layoutNodeName),
		EgressSecret: egressBearer, EgressSpare: egressSpare, EgressHost: layoutEgressHost,
		ScheduleName: scheduleName, ScheduleZone: layoutScheduleZone, ORName: orName,
		Assistant: []map[string]string{
			{"role": "user", "content": layoutLong("what blocks", s.TaskTitle+"?")},
			{"role": "assistant", "content": layoutLong("Nothing — it finished; the test is at", s.URL)},
		},
	}
}

// layoutScheduleZone is the zone of the fixture's schedule: the longest IANA
// name there is.
const layoutScheduleZone = "America/Argentina/ComodRivadavia"

// seedLayoutSchedules gives the selected project two schedules (Task 20546)
// with the fixture's long content: one whose last firing a gate refused, with
// a reason naming the fixture's strings, that a review gate holds the task of;
// and one cloop turned off, with its note. The pending task carries the first
// one's badge. It returns the first one's name.
func seedLayoutSchedules(t *testing.T, primary string, s sweepStrings) string {
	t.Helper()
	clip := func(v string, n int) string {
		if len(v) > n {
			v = v[:n]
		}
		return strings.TrimSpace(v)
	}
	name := clip(s.Tag+"_weekly_reconcile_backpressure_scan_for_"+s.Device, schedule.MaxNameBytes)
	cp, err := statedb.Open(state.DBPath(primary))
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	cp = cp.AsControlPlane()
	pdb, err := statedb.Open(state.DBPath(primary))
	if err != nil {
		t.Fatal(err)
	}
	defer pdb.Close()
	pdb = pdb.AsProject()
	week := time.Now().Add(-8 * 24 * time.Hour)
	newSchedule := func(n, cron string, tmpl schedule.Template) statedb.Schedule {
		sc, err := cp.CreateSchedule(primary, schedule.LocalOwner, schedule.Spec{Name: n, Cron: cron, TZ: layoutScheduleZone,
			Enabled: true, Overlap: schedule.OverlapQueueOne, Missed: schedule.MissedRunOnce, Template: tmpl},
			statedb.ScheduleChange{Actor: "layout-sweep", Now: week})
		if err != nil {
			t.Fatalf("schedule %q: %v", n, err)
		}
		return sc
	}
	held := newSchedule(name, "15 9 * * 1-5", schedule.Template{Title: s.TaskTitle, Priority: 3,
		Tags:        []string{clip(s.Tag, schedule.MaxTagBytes)},
		Description: layoutLong("Scan", s.RepoPath, "for vulnerable dependencies; see", s.URL),
		HumanGate:   true, GateBefore: true, MaxMinutes: 90})
	if _, err := cp.ClaimFiring(primary, held.ID, held.NextRunAt, schedule.Instances{}, statedb.ClaimOptions{
		Now: held.NextRunAt.Add(time.Minute), DecideRun: true, ClaimedBy: "layout-sweep",
		Refusal: layoutLong("the executor", s.Device, "refused the run of", s.TaskTitle, "— see", s.URL)}); err != nil {
		t.Fatalf("refuse %q's firing: %v", name, err)
	}
	off := newSchedule(clip("Patch_"+s.Project, schedule.MaxNameBytes), "0 4 * * 2", schedule.Template{Title: s.RiskTaskTitle})
	if _, err := cp.ClaimFiring(primary, off.ID, off.NextRunAt, schedule.Instances{}, statedb.ClaimOptions{
		Now: off.NextRunAt.Add(time.Minute), ClaimedBy: "layout-sweep",
		OwnerLost: layoutLong("its owner,", s.Email, "may no longer be acted for on", s.Project)}); err != nil {
		t.Fatalf("turn %q off: %v", off.Name, err)
	}
	task, err := pdb.LoadTask(2)
	if err != nil {
		t.Fatal(err)
	}
	fire := held.NextRunAt
	task.ScheduleID, task.FireAt = held.ID, &fire
	if err := pdb.UpsertTask(task); err != nil {
		t.Fatal(err)
	}
	return name
}

// seedLayoutReaders lists other on the selected project's readers list and
// the selected project on other's (Task 20503), so the Overview's Readers
// section names the fixture's long project name under both of its headings.
func seedLayoutReaders(t *testing.T, primary, other string) {
	t.Helper()
	db, err := statedb.Open(state.DBPath(primary))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, pair := range [][2]string{{primary, other}, {other, primary}} {
		if _, _, err := projectreaders.Add(db, pair[0], pair[1], "layout-sweep", nil); err != nil {
			t.Fatalf("list %s on %s's readers: %v", pair[1], pair[0], err)
		}
	}
}

// seedLayoutMove records a verified move of the project from another device
// onto the fixture's (Task 20496), whose copy on that device is still kept:
// the Move dialog offers to review it, and its result face draws the steps,
// what the move kept and the cleanup, with the fixture's long names.
func seedLayoutMove(t *testing.T, primary string, s sweepStrings) {
	t.Helper()
	const id = "5eed5eed5eed5eed"
	at := time.Now().Add(-3 * time.Hour).UTC()
	step := func(p projectmove.Phase, i int) projectmove.Step {
		return projectmove.Step{Phase: p, Started: at.Add(time.Duration(i) * time.Minute), Ended: at.Add(time.Duration(i)*time.Minute + 40*time.Second)}
	}
	work := "/var/lib/cloop/work/" + s.Project + "-1a2b3c4d"
	detail := projectmove.Detail{
		Timeline: []projectmove.Step{step(projectmove.PhasePreflight, 0), step(projectmove.PhaseQuiesce, 1),
			step(projectmove.PhaseCapture, 2), step(projectmove.PhaseSwitch, 3), step(projectmove.PhaseSeed, 4),
			step(projectmove.PhaseVerify, 5)},
		Capture: &projectmove.CaptureRecord{Delivery: projectmove.DeliverDevice, Bytes: 734003200,
			From: "device " + s.Device, WorkDir: work,
			Git: movegit.Manifest{Repository: true, Snapshot: &movegit.Snapshot{Ref: movegit.SnapshotRefPrefix + id,
				Commit: strings.Repeat("ab", 20)}}},
		Verify: &projectmove.VerifyRecord{Delivery: projectmove.DeliverDevice, Checked: 42},
		Retained: &projectmove.Retained{Command: "cloop executor move cleanup " + id,
			Source: layoutLong(s.Device, "keeps its working copy as it was, at", work+", with the move's hidden refs in its repository; runs now work on executor", s.Device)},
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		t.Fatal(err)
	}
	db, err := statedb.Open(state.DBPath(primary))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	row, err := db.CreateProjectMove(statedb.ProjectMoveRow{ID: id, ProjectPath: primary, ProjectName: s.Project,
		SourceBinding: "layout-sweep-old-device", TargetBinding: "layout-sweep-device", Phase: "verify",
		StartedBy: s.Email, CreatedAt: at, DetailJSON: string(raw)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AdvanceProjectMove(statedb.ProjectMoveUpdate{ID: id, FromPhase: "verify", FromVersion: row.Version,
		Phase: "done", DetailJSON: string(raw), At: at.Add(6 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
}

// layoutPool is the executor pool's name: as long as a pool's name may be,
// and only what one may hold.
const layoutPool = "observability-ingest-pipeline-gpu-a100-rack42-edge-runners-eu"

// seedLayoutPool creates an executor pool the way the dialog does (Task
// 20486), with labels and a cordon reason carrying the fixture's content, and
// has its controller name an old build, ask for runners and report volumes
// stuck Pending — so its card shows its runners, its volumes and two problems.
func seedLayoutPool(t *testing.T, ts *httptest.Server, s sweepStrings) {
	t.Helper()
	call := func(method, path, bearer, protocol string, body any) map[string]any {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(jsonBody(t, body)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("User-Agent", "cloop-executor-controller/dev+g4f8b3c2a1d9e.dirty")
			req.Header.Set(executorpool.ControllerProtocolHeader, protocol)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			t.Fatalf("%s %s = %d: %s", method, path, resp.StatusCode, raw)
		}
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return out
	}
	created := call(http.MethodPost, "/api/executor-pools", "", "", map[string]any{
		"name": layoutPool, "max_runners": 6, "credential": true,
		"labels":       map[string]string{"region": "eu-central-observability-ingest", "gpu": "a100-80gb-sxm4"},
		"capabilities": map[string]any{"harnesses": []string{"claude", "git"}},
		"audience":     []map[string]string{{"kind": "user", "value": s.Email}},
	})
	id := created["pool"].(map[string]any)["id"].(string)
	token := created["token"].(string)
	call(http.MethodPost, poolRunnersPath, token, "3", map[string]any{"count": 3})
	call(http.MethodPost, poolStatusPath, token, "3", map[string]any{"healthy": false, "reason": "StoragePending",
		"message": layoutLong("claim", layoutPool+"-storage-0", "is Pending: storage class", s.TaskTitle, "not found"),
		"storage": map[string]any{"claims": 3, "bound": 2, "pending": 1, "in_use": 2, "bytes_used": 12 << 30,
			"bytes_capacity": 120 << 30}})
	call(http.MethodPost, "/api/executor-pools/"+id+"/cordon", "", "", map[string]any{"reason": s.TaskTitle})
}

// The Billing tab's customer (Task 20530): long names, a dedicated node whose
// name and Azure resource ID are long unbroken words, as AKS makes them.
const (
	layoutCustomerName = "Internal_Platform_Observability_Ingest_Pipeline_Business_Unit_EMEA_North"
	layoutCustomerSlug = "internal-platform-observability-ingest-pipeline-emea-north"
	layoutNodeName     = "aks-observabilityingestpipelinegpu-41975320-vmss00000a"
	layoutNodeResource = "/subscriptions/0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b/resourceGroups/MC_internal_platform_observability_" +
		"ingest_rg_westeurope/providers/Microsoft.Compute/virtualMachineScaleSets/aks-observabilityingestpipelinegpu-41975320-vmss/" +
		"virtualMachines/10"
)

// orString is s, or else when s is empty.
func orString(s, orElse string) string {
	if s == "" {
		return orElse
	}
	return s
}

// seedHubRead is seedHub returning the answer's body.
func seedHubRead(t *testing.T, ts *httptest.Server, method, path, body string) string {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		t.Fatalf("%s %s = %d: %s", method, path, resp.StatusCode, raw)
	}
	return string(raw)
}

// seedLayoutBilling makes the customer the Billing tab lists, with a budget
// past its first threshold, a pool of its own made in one request with a
// dedicated node up and one gone, and a month of spend split every way: its
// project's models and executor time, the node's estimated hours and the
// cloud's bill in euros with a markup, and a billed resource nobody could be
// given.
func seedLayoutBilling(t *testing.T, srv *Server, ts *httptest.Server, primary string, s sweepStrings) {
	t.Helper()
	store, err := srv.OpenCustomerStore()
	if err != nil {
		t.Fatal(err)
	}
	nodeName := orString(s.NodeName, layoutNodeName)
	c, err := store.Create(customer.Customer{Slug: layoutCustomerSlug, Name: orString(s.CustomerName, layoutCustomerName),
		BillingContact: "billing@example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	created := map[string]any{}
	if err := json.Unmarshal([]byte(seedHubRead(t, ts, http.MethodPost, "/api/executor-pools", jsonBody(t, map[string]any{
		"name": "observability-ingest-dedicated-a100", "max_runners": 4, "customer": c.ID,
	}))), &created); err != nil {
		t.Fatal(err)
	}
	pool := created["pool"].(map[string]any)["id"].(string)
	seedHub(t, ts, http.MethodPut, "/api/customers/"+c.ID+"/budget", jsonBody(t, map[string]any{
		"caps": map[string]any{"total": 1000, "model": 400, "cloud": 250}, "mode": "hard_stop", "reason": s.TaskTitle}))
	db, err := statedb.Open(state.DBPath(primary))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	at := now.Add(-2 * time.Minute)
	if month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC); at.Before(month) {
		at = month
	}
	ev := func(id, kind, unit string, qty, price float64, source, project string) metering.Event {
		return metering.Event{ID: metering.EventID("layout", id), CustomerID: c.ID, Project: project,
			ExecutorID: "pool:" + pool, Kind: kind, Unit: unit, Quantity: qty, UnitPrice: price, Source: source, OccurredAt: at}
	}
	if _, err := metering.New(db, "layout").Record(
		ev("model", metering.KindModelCostUSD, metering.UnitUSD, 262.5, 1, metering.SourceModelRelay, primary),
		ev("runtime", metering.KindExecutorSeconds, metering.UnitSeconds, 36000, 2.5/3600, metering.SourceRunMeter, primary),
	); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordPoolNodes(statedb.PoolNodeReport{PoolID: pool, CredentialID: "layout", Complete: false, At: at,
		Nodes: []statedb.PoolNodeRow{
			{NodeUID: "uid-up", NodeName: nodeName, Provisioner: "aks", NodePool: "observabilityingest", VMSize: "Standard_ND96asr_v4",
				Region: "westeurope", Zone: "westeurope-3", ResourceID: layoutNodeResource, CreatedAt: at.Add(-6 * time.Hour),
				ReadyAt: at.Add(-5 * time.Hour)},
			{NodeUID: "uid-gone", NodeName: nodeName + "-0b", Provisioner: "aks", NodePool: "observabilityingest",
				VMSize: "Standard_ND96asr_v4", Region: "westeurope", ResourceID: layoutNodeResource + "1",
				CreatedAt: at.Add(-9 * time.Hour), ReadyAt: at.Add(-8 * time.Hour), DeletedAt: at.Add(-7 * time.Hour)},
		}}); err != nil {
		t.Fatal(err)
	}
	day := at.Truncate(24 * time.Hour)
	est := ev("estimate", metering.KindCloudComputeEstimate, metering.UnitNodeHours, 6, 27.2, metering.SourceCloudEstimate, "")
	if _, err := db.AdvanceCloudEstimate("azure", pool, "uid-up", func(statedb.CloudNodeState) (statedb.CloudNodeWrite, bool) {
		return statedb.CloudNodeWrite{EstimatedTo: at, Estimates: []statedb.CloudEstimate{{EventID: est.ID, Provider: "azure",
			PoolID: pool, NodeUID: "uid-up", NodeName: nodeName, CustomerID: c.ID, ResourceID: layoutNodeResource,
			VMSize: "Standard_ND96asr_v4", Region: "westeurope", Day: day, From: at.Add(-6 * time.Hour), To: at, Hours: 6,
			UnitPrice: 27.2, Priced: true, RecordedAt: at}}, Events: []statedb.UsageEvent{est.Row(at, "layout")}}, true
	}); err != nil {
		t.Fatal(err)
	}
	actual := ev("actual", metering.KindCloudCostActual, "eur", 54.4, 1.08, metering.SourceCloudBilling, "")
	markup := ev("markup", metering.KindCloudCostMarkup, "eur", 5.44, 1.08, metering.SourceCloudBilling, "")
	orphan := metering.Event{ID: metering.EventID("layout", "orphan"), CustomerID: metering.OverheadBucket,
		Kind: metering.KindCloudCostActual, Unit: "eur", Quantity: 3.2, UnitPrice: 1.08, Source: metering.SourceCloudBilling,
		OccurredAt: at}
	vmss := strings.TrimSuffix(layoutNodeResource, "/virtualMachines/10")
	disk := strings.Replace(vmss, "virtualMachineScaleSets/aks-observabilityingestpipelinegpu-41975320-vmss",
		"disks/pvc-0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b-observability-ingest-scratch", 1)
	if _, err := db.ApplyCloudDay("azure", "/subscriptions/0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b", day,
		func(statedb.CloudDayState) (statedb.CloudDayWrite, bool) {
			return statedb.CloudDayWrite{Day: statedb.CloudCostDay{SyncedAt: at, CoveredAt: at}, ReplaceLines: true,
				Lines: []statedb.CloudCostLine{
					{ResourceID: vmss, PoolTag: pool, Currency: "EUR", Cost: 54.4, CostUSD: 58.75, USDKnown: true,
						CustomerID: c.ID, PoolID: pool, Attribution: "record", SyncedAt: at},
					{ResourceID: disk, CustomerTag: s.Project, Currency: "EUR", Cost: 3.2, CostUSD: 3.46, USDKnown: true,
						CustomerID: metering.OverheadBucket, Attribution: "customer_tag_unknown", SyncedAt: at},
				},
				Postings: []statedb.CloudPosting{
					{CustomerID: c.ID, PoolID: pool, Currency: "eur", Kind: metering.KindCloudCostActual, Revision: 1,
						Amount: 54.4, USDRate: 1.08, EventID: actual.ID, PostedAt: at},
					{CustomerID: c.ID, PoolID: pool, Currency: "eur", Kind: metering.KindCloudCostMarkup, Revision: 1,
						Amount: 5.44, USDRate: 1.08, MarkupPercent: 10, EventID: markup.ID, PostedAt: at},
					{CustomerID: metering.OverheadBucket, Currency: "eur", Kind: metering.KindCloudCostActual, Revision: 1,
						Amount: 3.2, USDRate: 1.08, EventID: orphan.ID, PostedAt: at},
				},
				Events: []statedb.UsageEvent{actual.Row(at, "layout"), markup.Row(at, "layout"), orphan.Row(at, "layout")}}, true
		}); err != nil {
		t.Fatal(err)
	}
	// The 50% alert of the model cap, as the budget watch records it.
	if _, err := db.RecordCustomerBudgetAlert(statedb.CustomerBudgetAlertRow{
		Key: c.ID + ":" + at.Format("2006-01") + ":provider:model:50@400", CustomerID: c.ID, Period: at.Format("2006-01"),
		RecordedAt: at, RecordedBy: "layout"}, "layout-alert", "budget.threshold", "{}", nil); err != nil {
		t.Fatal(err)
	}
}

// seedLayoutForwarder enrolls a device forwarder with a long name and binds it
// to the project.
func seedLayoutForwarder(t *testing.T, dir string, s sweepStrings) {
	t.Helper()
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatalf("open control plane: %v", err)
	}
	defer db.Close()
	dev := `{"kind":"usb","usb":{"vendor_id":"0627","product_id":"0001"},"label":` + strconv.Quote("Bench tablet beside "+s.Device) + `}`
	if err := db.PutForwarder(statedb.ForwarderRow{ForwarderID: "layoutfwd0001", Name: s.Device + "-forwarder",
		SecretHash: "00", DeviceJSON: dev}); err != nil {
		t.Fatalf("PutForwarder: %v", err)
	}
	if err := db.PutForwarderBinding(statedb.ForwarderBindingRow{ID: "fbd_layout0001", ForwarderID: "layoutfwd0001",
		Project: dir, CreatedBy: s.Email, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(48 * time.Hour),
		Note: layoutLong("Bench", s.URL)}); err != nil {
		t.Fatalf("PutForwarderBinding: %v", err)
	}
}

// seedLayoutDevice registers an enrolled remote device with a long name and a
// stored inventory, the way seedDevice does for the virtual-executor tests.
func seedLayoutDevice(t *testing.T, dir string, s sweepStrings) string {
	t.Helper()
	const id = "layout-sweep-device"
	caps := remote.AgentCapabilities{
		ContainerRuntimes: []string{"docker", "podman"}, OCIRuntimes: []string{"runc", "runsc", "kata-runtime"},
		PacketFilter: true,
		USBDevices: []executor.USBDevice{{
			Port: "1-1.4.3", Bus: 1, Dev: 7, VendorID: "1050", ProductID: "0030",
			Manufacturer: "Yubico", Product: "YubiHSM 2 hardware security module for " + s.Device,
			Serial: "0031650425", Node: "/dev/bus/usb/001/007",
		}},
	}
	dev, err := remote.NewExecutor(remote.Options{ID: id, Name: s.Device, Capabilities: caps})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	if err := executor.DefaultRegistry.Register(dev); err != nil {
		t.Fatalf("Register: %v", err)
	}
	t.Cleanup(func() { executor.DefaultRegistry.Unregister(id) })
	t.Cleanup(func() {
		db, err := statedb.Open(state.DBPath(dir))
		if err != nil {
			return
		}
		defer db.Close()
		rows, _ := db.ListVirtualExecutors()
		for _, v := range rows {
			executor.DefaultRegistry.Unregister(v.ID)
		}
	})
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatalf("open control plane: %v", err)
	}
	defer db.Close()
	raw, _ := json.Marshal(caps)
	row := statedb.ExecutorRow{ID: id, Name: s.Device, Kind: executor.KindRemoteAgent, Capabilities: raw}
	if s.DeviceLabel != "" {
		row.Labels = map[string]string{"rack": s.DeviceLabel}
		// On the device's credential too: the Executors panel shows the labels
		// the hub records there, the ones label grants are matched against
		// (Task 20432), so that is where the label must be to reach the page.
		if err := db.PutAgentCredential(statedb.AgentCredentialRow{AgentID: id, Name: s.Device,
			SecretHash: "layout-sweep-device-credential", Labels: row.Labels}); err != nil {
			t.Fatalf("PutAgentCredential: %v", err)
		}
	}
	if err := db.UpsertExecutor(row); err != nil {
		t.Fatalf("UpsertExecutor: %v", err)
	}
	return id
}

// seedLayoutActivity fills the project's activity log, provider-call log and
// replay history, each with the fixture's long content.
func seedLayoutActivity(t *testing.T, dir string, s sweepStrings) {
	t.Helper()
	q, err := taskqueue.Open(dir)
	if err != nil {
		t.Fatalf("taskqueue.Open: %v", err)
	}
	defer q.Close()
	for _, e := range []taskqueue.Entry{
		{Kind: taskqueue.KindTask, TaskID: 1, Title: s.TaskTitle, Status: taskqueue.StatusDone,
			Description: layoutLong("Dispatch on", s.Device), OutputSummary: layoutLong("Committed to", s.RepoPath)},
		{Kind: taskqueue.KindTask, TaskID: 3, Title: "Backfill_the_audit_trail_for_grants_minted_before_the_checkpoint_rollout",
			Status: taskqueue.StatusFailed, ErrorMessage: layoutLong("open", s.RepoPath+"/.cloop/state.db: no such file")},
	} {
		if _, err := q.Enqueue(e); err != nil {
			t.Fatalf("Enqueue: %v", err)
		}
	}

	if _, err := state.AppendProviderCall(dir, statedb.ProviderCallRow{
		Provider: "anthropic", Model: "claude-opus-5-5", TaskID: 1, TaskTitle: s.TaskTitle,
		RequestID: "req_" + strings.Repeat("0a1b2c3d", 6),
		Prompt:    layoutLong(s.PromptMarker, "Fix", s.URL, "in", s.RepoPath),
		Response:  layoutLong("Done:", s.RepoPath), Status: "ok",
		Headers:     `{"anthropic-ratelimit-requests-reset":"2026-10-11T12:00:00Z","x-request-path":"` + s.URL + `"}`,
		InputTokens: 1200, OutputTokens: 800, LatencyMs: 2345,
	}); err != nil {
		t.Fatalf("AppendProviderCall: %v", err)
	}

	conn, err := statedb.OpenConn(state.StateDBPath(state.ActiveDir(dir)), statedb.ReadWrite)
	if err != nil {
		t.Fatalf("OpenConn: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Exec(`INSERT INTO replay_runs(
			created_at, task_id, task_title, original_provider, original_model, target_provider, target_model,
			prompt, original_output, replayed_output, similarity_score, equivalence_score, equivalence_rationale,
			duration_ms, input_tokens, output_tokens, error
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		time.Now().UTC().Format(time.RFC3339Nano), 1, s.TaskTitle, "anthropic", "claude-opus-5-5",
		"openai", "gpt-5-codex-max-long-context-preview", layoutLong("Fix", s.URL),
		layoutLong("ORIGINAL", s.RepoPath), layoutLong(s.ReplayOutput, s.RepoPath),
		0.42, 3, layoutLong("Both edit", s.RepoPath), 4321, 1200, 900, ""); err != nil {
		t.Fatalf("insert replay_runs: %v", err)
	}
}

// fileLayoutRequest files an access request for the fixture secret as somebody
// else, so the Secrets tab has one for this hub's admin to decide.
func fileLayoutRequest(t *testing.T, dir string, s sweepStrings) {
	t.Helper()
	bs, err := openBrokersAt(dir)
	if err != nil {
		t.Fatalf("open brokers: %v", err)
	}
	defer bs.close()
	if bs.secret == nil {
		t.Fatalf("no secret broker: %+v", bs.status)
	}
	subject, err := secretbroker.ParseSubject("project:*")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bs.secret.RequestAccess(context.Background(), secretbroker.AccessRequestInput{
		SecretRef: s.Secret, Subject: subject,
		Constraints:   secretbroker.Constraints{EnvKeys: []string{"OBSERVABILITY_INGEST_PIPELINE_DEPLOY_KEY"}},
		TTL:           time.Hour,
		Justification: layoutLong("Needed to deploy", s.Project, "from", s.RepoPath),
		Actor:         s.Email,
	}); err != nil {
		t.Fatalf("RequestAccess: %v", err)
	}
}

// layoutTabs is every switchTab target. What each looks like once its fixture
// content has rendered is TAB_READY in the driver, which fails a tab it has no
// entry for.
var layoutTabs = []string{
	"overview", "tasks", "requirements", "knowledge", "queue", "kanban", "timeline", "kb", "deps", "risk-matrix", "analytics",
	"chat", "assistant", "replay", "provider-calls",
	"projects", "budget", "executors", "secrets", "audit", "quotas", "telemetry", "billing", "settings",
}

// ── What the driver reports ──────────────────────────────────────────────────

type layoutResults struct {
	Error        string             `json:"error"`
	Scenarios    []layoutScenario   `json:"scenarios"`
	AllowSeen    []string           `json:"allow_seen"`
	Openers      []string           `json:"openers"`
	Views        []string           `json:"views"`
	SelfTest     *layoutMeasurement `json:"self_test"`
	SelfTestWide *layoutMeasurement `json:"self_test_wide"`
	Exceptions   []struct {
		Scenario string `json:"scenario"`
		Message  string `json:"message"`
	} `json:"exceptions"`
	// Scripts beyond the page's own four, and errors the page logged, each by
	// the scenario running when they happened (Task 20456).
	Scripts []struct {
		Scenario string `json:"scenario"`
		Script   string `json:"script"`
	} `json:"scripts"`
	Console []struct {
		Scenario string `json:"scenario"`
		Message  string `json:"message"`
	} `json:"console"`
	BootMS    int `json:"boot_ms"`
	ElapsedMS int `json:"elapsed_ms"`
}

// runLayoutSweep runs the driver against base and decodes what it printed.
func runLayoutSweep(t *testing.T, node, chrome, base string, fx layoutFixture, only []string) layoutResults {
	t.Helper()
	cfg := map[string]any{
		"viewports": layoutViewports, "dark_viewport": layoutDarkViewport, "tabs": layoutTabs,
		"allow": layoutScrollAllowlist, "fixture": fx, "only": only,
		"shots": os.Getenv("LAYOUT_SWEEP_SHOTS"),
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "layout-sweep.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Bounded, so a stalled Chrome cannot hold the package to its timeout
	// (Task 20340).
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, node, mustAbs(t, "testdata/layout_sweep_browser.js"), chrome, base, cfgPath).Output()
	if os.Getenv("LAYOUT_SWEEP_DEBUG") != "" {
		_ = os.WriteFile(filepath.Join(os.TempDir(), "layout-sweep-out.json"), out, 0o644)
	}
	var got layoutResults
	if jerr := json.Unmarshal(out, &got); jerr != nil {
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("driving the browser failed: %v / %v\nstdout:\n%s\nstderr:\n%s", err, jerr, out, stderr)
	}
	return got
}

// layoutFindings turns a run into its defects (layoutsweep.Findings): one
// fault seen at five widths in two themes is one line naming them all.
func layoutFindings(scenarios []layoutScenario) []layoutFinding {
	return layoutsweep.Findings(scenarios)
}

// TestLayoutSweep_EveryTabAndDialogFits is the sweep itself. Its subtests read
// from one browser run: booting the dashboard and opening every dialog is the
// cost, and every assertion shares it.
func TestLayoutSweep_EveryTabAndDialogFits(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("no Chrome/Chromium installed; cannot lay the dashboard out")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; cannot drive the browser")
	}
	ts, fx := seedLayoutHub(t)
	// LAYOUT_SWEEP_ONLY=td-overlay,tab:tasks runs just those, for working on
	// one panel; the coverage checks below are skipped with it.
	var only []string
	if o := os.Getenv("LAYOUT_SWEEP_ONLY"); o != "" {
		only = strings.Split(o, ",")
	}
	got := runLayoutSweep(t, node, chrome, ts.URL, fx, only)
	t.Logf("layout sweep: %d scenarios in %.1fs (boot %.1fs)", len(got.Scenarios),
		float64(got.ElapsedMS)/1000, float64(got.BootMS)/1000)
	if got.Error != "" {
		t.Fatalf("the driver failed: %s", got.Error)
	}

	t.Run("every tab and dialog was laid out", func(t *testing.T) {
		if len(only) > 0 {
			t.Skip("LAYOUT_SWEEP_ONLY narrows the run")
		}
		want := map[string]bool{}
		for _, tab := range layoutTabs {
			want["tab:"+tab] = true
		}
		for _, k := range got.Openers {
			want["dialog:"+k] = true
		}
		// A tab's other views (Task 20465): the Traceability view at least.
		if !slices.Contains(got.Views, "requirements-trace") {
			t.Errorf("the driver's VIEWS lost the Traceability view: %v", got.Views)
		}
		for _, k := range got.Views {
			want["view:"+k] = true
		}
		for _, s := range got.Scenarios {
			delete(want, s.Name)
		}
		if len(want) > 0 {
			t.Errorf("never measured: %s", strings.Join(sortedSet(want), ", "))
		}
	})

	t.Run("each scenario opened with its content and was measured everywhere", func(t *testing.T) {
		for _, s := range got.Scenarios {
			if s.Error != "" {
				// The opener could not reach its dialog, or the dialog never
				// showed the fixture's content: measuring it anyway would
				// measure an empty or a wrong box.
				t.Errorf("%s: %s", s.Name, s.Error)
				continue
			}
			want := len(layoutViewports) + 1 // and once more in the dark
			if strings.HasPrefix(s.Name, "dialog:mobileNavOverlay") {
				want = 4 // the phone menu exists only below the tablet breakpoint: three phones and the dark one
			}
			if s.Name == "dialog:provider-model-overlay#openrouter" {
				want = 3 // the OpenRouter picker at 360, 768 and 1280 px (Task 20551)
			}
			if len(s.Measurements) != want {
				t.Errorf("%s: measured %d times, want %d", s.Name, len(s.Measurements), want)
			}
			for _, m := range s.Measurements {
				// A scope that matched nothing visible, or a tree with nothing
				// in it, passes every check below without testing anything.
				if m.Roots == 0 || m.Elements < 3 {
					t.Errorf("%s at %s: nothing on screen to measure (%d roots, %d elements)",
						s.Name, m.Viewport, m.Roots, m.Elements)
				}
			}
		}
	})

	t.Run("nothing threw", func(t *testing.T) {
		for _, e := range got.Exceptions {
			t.Errorf("%s: uncaught %s", e.Scenario, e.Message)
		}
	})

	// Every tab whose code and markup arrive on first open (DEFERRED_TABS,
	// Tasks 20386 and 20456) is measured here as it is the first time a person
	// opens it: its script is fetched by that open and no earlier — not by
	// boot, nor by opening the project, nor by another tab — and drawing it
	// logs no error.
	t.Run("each deferred tab arrived with its first open and logged nothing", func(t *testing.T) {
		if len(only) > 0 {
			t.Skip("LAYOUT_SWEEP_ONLY narrows the run")
		}
		first := map[string]string{}
		for _, f := range got.Scripts {
			if _, ok := first[f.Script]; !ok {
				first[f.Script] = f.Scenario
			}
		}
		swept := map[string]bool{}
		for _, tab := range layoutTabs {
			swept[tab] = true
		}
		deferred := map[string]bool{}
		for _, tab := range deferredTabNames(t) {
			if !swept[tab] {
				continue
			}
			deferred["tab:"+tab] = true
			if at := first[tab]; at != "tab:"+tab {
				t.Errorf("%s.js was first fetched during %q, want the first open of its own tab (tab:%s)", tab, at, tab)
			}
		}
		if len(deferred) < 15 {
			t.Fatalf("only %d deferred tabs were swept; DEFERRED_TABS names 18, so this check has gone vacuous", len(deferred))
		}
		for _, c := range got.Console {
			if deferred[c.Scenario] {
				t.Errorf("%s logged an error: %s", c.Scenario, c.Message)
			}
		}
	})

	t.Run("nothing overflows", func(t *testing.T) {
		for _, f := range layoutFindings(got.Scenarios) {
			t.Errorf("%s", f)
		}
	})

	t.Run("every allowlisted scroller is still on the page", func(t *testing.T) {
		if len(only) > 0 {
			t.Skip("LAYOUT_SWEEP_ONLY narrows the run")
		}
		seen := map[string]bool{}
		for _, s := range got.AllowSeen {
			seen[s] = true
		}
		for _, a := range layoutScrollAllowlist {
			if !seen[a.Selector] {
				t.Errorf("layoutScrollAllowlist names %q, which nothing in the sweep drew: drop the "+
					"entry, or it will excuse whatever comes to match it next", a.Selector)
			}
		}
	})

	t.Run("the gate fails on a broken page", func(t *testing.T) {
		checkLayoutSelfTest(t, got.SelfTest, got.SelfTestWide)
	})
}

// checkLayoutSelfTest holds the probe to the fixture the driver breaks on
// purpose: each defect is reported, through the same findings the sweep
// fails on, and the truncation and the allowlisted scroller are not.
func checkLayoutSelfTest(t *testing.T, plain, wide *layoutMeasurement) {
	t.Helper()
	if plain == nil || wide == nil {
		t.Fatal("the driver ran no self-test")
	}
	findings := layoutFindings([]layoutScenario{{Name: "self-test", Measurements: []layoutMeasurement{*plain}}})
	found := func(kind, id string) bool {
		for _, f := range findings {
			if f.Kind == kind && strings.Contains(f.Where, "#"+id) {
				return true
			}
		}
		return false
	}
	for _, c := range []struct{ kind, id, what string }{
		{"clip", "stClip", "a box that hides the end of its text"},
		{"spill", "stSpill", "text running out of a squeezed flex item"},
		{"scroll", "stScroll", "a box scrolling sideways that is not allowlisted"},
		{"control", "stButton", "a button hanging off the edge of the screen"},
	} {
		if !found(c.kind, c.id) {
			t.Errorf("the probe did not report %s (#%s as %s); the sweep cannot be trusted to "+
				"report one either. Findings: %v", c.what, c.id, c.kind, findings)
		}
	}
	for _, f := range findings {
		if strings.Contains(f.Where, "#stEllipsis") || strings.Contains(f.Where, "#stAllowed") {
			t.Errorf("the probe reported a deliberate truncation or an allowlisted scroller: %s", f)
		}
	}
	if len(findings) != 4 {
		t.Errorf("the self-test page has four defects and the probe reported %d: %v", len(findings), findings)
	}
	if plain.Page.OverflowPx > 1 {
		t.Errorf("the self-test page overflowed by %dpx before anything wide was added", plain.Page.OverflowPx)
	}
	wf := layoutFindings([]layoutScenario{{Name: "self-test", Measurements: []layoutMeasurement{*wide}}})
	var page, zoom bool
	for _, f := range wf {
		page = page || f.Kind == "page"
		zoom = zoom || f.Kind == "zoom"
	}
	if !page || !zoom {
		t.Errorf("a box %dpx wider than the screen did not report the document scrolling sideways "+
			"(%v) and the phone zooming out (%v): %v", 200, page, zoom, wf)
	}
}

// ── Static gates: no browser needed ──────────────────────────────────────────
//
// These hold the sweep's lists against the page on every runner, browser or
// not: a dialog or tab added without an entry fails here first.

var (
	openOverlayCall = regexp.MustCompile(`\bopenOverlay\(`)
	openerKey       = regexp.MustCompile(`(?m)^  '([A-Za-z0-9_-]+)(?:#[a-z-]+)?': \{`)
	quotedArg       = regexp.MustCompile(`^\s*'([^']+)'`)
	identArg        = regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)\s*[,)]`)
	switchTabTarget = regexp.MustCompile(`switchTab\('([a-z-]+)'\)`)
	tabPanelID      = regexp.MustCompile(`id="tab-([a-z-]+)"`)
)

// overlayCallSites returns the overlay each openOverlay() call in the front end
// opens, by id, with the call sites that open it.
func overlayCallSites(t *testing.T) map[string][]string {
	t.Helper()
	files := append([]string(nil), bundleFiles...)
	for _, d := range deferredScripts {
		files = append(files, d.path)
	}
	out := map[string][]string{}
	for _, file := range files {
		if file == "assets/js/00-overlay.js" {
			continue // the helper itself
		}
		b, err := assetFS.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		src := string(b)
		code := maskJS(src) // a call in a comment or a string is not a call
		for _, loc := range openOverlayCall.FindAllStringIndex(code, -1) {
			at := fmt.Sprintf("%s:%d", file, strings.Count(src[:loc[0]], "\n")+1)
			arg := src[loc[1]:]
			if m := quotedArg.FindStringSubmatch(arg); m != nil {
				out[m[1]] = append(out[m[1]], at)
				continue
			}
			m := identArg.FindStringSubmatch(arg)
			if m == nil {
				t.Errorf("%s: cannot tell which dialog this openOverlay() opens; pass its id, or "+
					"an element fetched by id just above the call", at)
				continue
			}
			// The element the variable holds: the nearest assignment above the
			// call that fetches one by id.
			bind := regexp.MustCompile(`\b` + regexp.QuoteMeta(m[1]) +
				`\s*=\s*(?:document\.getElementById|el)\(\s*'([^']+)'\s*\)`)
			all := bind.FindAllStringSubmatch(src[:loc[0]], -1)
			if len(all) == 0 {
				t.Errorf("%s: openOverlay(%s) — no `%s = document.getElementById('…')` above it to "+
					"say which dialog it is", at, m[1], m[1])
				continue
			}
			id := all[len(all)-1][1]
			out[id] = append(out[id], at)
		}
	}
	return out
}

// layoutOpenerKeys reads the OPENERS registry's keys out of the driver.
func layoutOpenerKeys(t *testing.T) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "layout_sweep_browser.js"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	start := strings.Index(src, "\nconst OPENERS = {\n")
	end := strings.Index(src[max(start, 0):], "\n};\n")
	if start < 0 || end < 0 {
		t.Fatal("testdata/layout_sweep_browser.js has no `const OPENERS = {` … `};` block")
	}
	keys := map[string]bool{}
	for _, m := range openerKey.FindAllStringSubmatch(src[start:start+end], -1) {
		keys[m[1]] = true
	}
	return keys
}

// TestLayoutSweep_EveryDialogHasAnOpener keeps the sweep's dialogs in step with
// the page's: every overlay an openOverlay() call opens needs an opener that
// reaches it with realistic content, and an opener for a dialog nothing opens
// any more is dead weight that would hide the gap.
func TestLayoutSweep_EveryDialogHasAnOpener(t *testing.T) {
	calls := overlayCallSites(t)
	openers := layoutOpenerKeys(t)
	if len(calls) < 30 || len(openers) < 30 {
		t.Fatalf("found %d dialogs opened and %d openers; the dashboard has ~37 of each, so a "+
			"pattern here has drifted and the comparison below would pass vacuously", len(calls), len(openers))
	}
	for id, at := range calls {
		if !openers[id] {
			t.Errorf("#%s is opened at %s but has no opener in testdata/layout_sweep_browser.js's "+
				"OPENERS, so the layout sweep never lays it out. Add one that opens it the way a user "+
				"does, with the fixture's long content in it.", id, strings.Join(at, ", "))
		}
	}
	for id := range openers {
		if _, ok := calls[id]; !ok {
			t.Errorf("OPENERS has an opener for #%s, which no openOverlay() call opens any more", id)
		}
	}
}

// TestLayoutSweep_EveryTabIsSwept does the same for the tabs: every switchTab
// target and every tab panel is in layoutTabs, and nothing else is.
func TestLayoutSweep_EveryTabIsSwept(t *testing.T) {
	page := loadAssets().page.contents
	targets := map[string]bool{}
	for _, m := range switchTabTarget.FindAllStringSubmatch(page, -1) {
		targets[m[1]] = true
	}
	for _, m := range tabPanelID.FindAllStringSubmatch(page, -1) {
		targets[m[1]] = true
	}
	if len(targets) < 20 {
		t.Fatalf("found %d tabs in index.html; it has 21, so the patterns here have drifted", len(targets))
	}
	swept := map[string]bool{}
	for _, tab := range layoutTabs {
		swept[tab] = true
	}
	for _, name := range sortedSet(targets) {
		if !swept[name] {
			t.Errorf("tab %q is on the page but not in layoutTabs, so the layout sweep never lays it out", name)
		}
	}
	for _, name := range sortedSet(swept) {
		if !targets[name] {
			t.Errorf("layoutTabs names %q, which is not a tab on the page", name)
		}
	}
}

// sortedSet returns m's keys in order.
func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// deferredTabNames is DEFERRED_TABS as 01-overview.js declares it: the tabs
// whose markup and code are fetched on their first open.
func deferredTabNames(t *testing.T) []string {
	t.Helper()
	m := regexp.MustCompile(`const DEFERRED_TABS = \[([^\]]*)\]`).FindStringSubmatch(loadAssets().bundle)
	if m == nil {
		t.Fatal("01-overview.js no longer declares DEFERRED_TABS; this check reads it")
	}
	var out []string
	for _, n := range regexp.MustCompile(`'([a-z-]+)'`).FindAllStringSubmatch(m[1], -1) {
		out = append(out, n[1])
	}
	return out
}

// seedLayoutRequirements gives the Requirements tab (Task 20458) a requirement
// whose last check failed — its command, its output and its summary the
// fixture's long unbroken names — one with no tests that a person marked
// fulfilled, a must, so that lint names it; and two drafts the model wrote,
// awaiting approval in the Draft dialog (Task 20462), the second repeating the
// first.
// seedLayoutKnowledge connects a knowledge source on the sweep's hub (Task
// 20473) — its name, its last sync's error and its document's title, path and
// passage carry the fixture's content — and binds it to the selected project,
// narrowed to a space, so Settings → Knowledge sources, the project's Knowledge
// tab and its test search all have something long to lay out.
func seedLayoutKnowledge(t *testing.T, srv *Server, primary string, s sweepStrings) {
	t.Helper()
	db, err := srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	src, err := db.CreateKnowledgeSource(statedb.KnowledgeSourceRow{Kind: "confluence", Name: s.Source, Scope: "org",
		Config: `{"deployment":"datacenter","base_url":"https://wiki.internal.example.com/confluence","auth":"bearer",` +
			`"spaces":["ENG","OBSERVABILITY_INGEST_PIPELINE_RUNBOOKS"]}`, Enabled: true}, "layout-sweep")
	if err != nil {
		t.Fatal(err)
	}
	svc := knowledge.New(db)
	if _, err := svc.Index(src.ID, knowledge.Document{ExternalID: "4242", Title: s.TaskTitle, URL: s.URL,
		Space: "ENG", Ancestors: []string{s.RiskTaskTitle, s.FailedTaskTitle},
		Body: "# " + s.RunningTaskTitle + "\n\n" + layoutLong("The ingest pipeline sheds load at", s.Device,
			"before the queue at", s.RepoPath, "fills; the dashboards are at", s.URL, "and the incident that taught us is",
			s.TaskTitle, "— ingest backpressure is what the alert means.")}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.For(knowledge.PrincipalFor(false, nil, nil, "", "layout-sweep")).Bind(context.Background(),
		knowledge.Project{Path: primary, Name: s.Project}, src.ID, knowledge.Filter{Spaces: []string{"ENG"}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := db.RecordKnowledgeSyncOutcome(src.ID, statedb.KnowledgeSyncOutcome{Status: knowledge.StatusError,
		Error: s.SyncError, Origin: knowledge.OriginSchedule, StartedAt: now.Add(-2 * time.Minute),
		FinishedAt: now.Add(-time.Minute), Report: `{"pages":3,"listed":120,"created":1,"updated":7,"unchanged":112}`}); err != nil {
		t.Fatal(err)
	}
}

func seedLayoutRequirements(t *testing.T, primary string, s sweepStrings) {
	t.Helper()
	db, err := statedb.Open(state.DBPath(primary))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cmd := layoutLong("go test", s.RepoPath+"/...", "-run", s.FailedTaskTitle)
	failed, err := db.AddRequirement(requirements.Requirement{
		// A tag holds only letters, digits and -_.:/, so it is the same long
		// one in both sweeps.
		Title: s.TaskTitle, Priority: requirements.PriorityMust,
		Tags:        []string{"observability_ingest_pipeline_backpressure_alerts_rollout_26"},
		Description: layoutLong("Every dispatch to", s.Device, "is recorded at", s.URL),
		Tests:       []requirements.Test{{Name: s.Tag, Command: cmd}},
	}, s.Email)
	if err != nil {
		t.Fatal(err)
	}
	out := layoutLong("--- FAIL:", s.FailedTaskTitle, "\n    open", s.RepoPath+"/.cloop/state.db: no such file", "\n", s.URL)
	if _, err := db.RecordRequirementChecks(statedb.CheckRecord{RunID: "run_layout", Commit: "a1b2c3d4e5f6a7b8c9d0",
		ExecutorID: s.Device, CheckedBy: s.Email}, []requirements.Result{{
		RequirementID: failed.ID, Fingerprint: failed.Fingerprint(), Method: requirements.MethodTests,
		Verdict: requirements.VerdictUnfulfilled, Summary: layoutLong("test", s.Tag, "failed (exit 1)"),
		StartedAt: time.Now().Add(-time.Hour),
		Tests: []requirements.TestResult{{Name: s.Tag, Command: cmd, Outcome: requirements.OutcomeFail, ExitCode: 1,
			DurationMS: 1234, Output: out}},
	}}); err != nil {
		t.Fatal(err)
	}
	// Two red-green proofs of its test (Task 20464): one broken on the change,
	// the long output shown; the newest vacuous, its test files — long paths —
	// laid over the base. The card's badge and the details' proofs are
	// measured with the fixture's names.
	file := requirements.ProofFile{Path: layoutLong(s.RepoPath, "/tests/", s.Tag) + "_test.go", Status: requirements.FileAdded}
	side := func(outcome string, code int, output string) requirements.ProofSide {
		return requirements.ProofSide{Commit: "a1b2c3d4e5f6a7b8c9d0", Tests: []requirements.TestResult{{Name: s.Tag, Command: cmd,
			Outcome: outcome, ExitCode: code, DurationMS: 987, Output: output}}}
	}
	for _, p := range []requirements.Proof{
		{RequirementID: failed.ID, Fingerprint: failed.Fingerprint(), BaseFrom: requirements.BaseFromTest, CodeChanged: true,
			Before: requirements.ProofSide{Commit: "a1b2c3d4e5f6a7b8c9d0", Skipped: layoutLong("not run:", s.FailedTaskTitle)},
			After:  side(requirements.OutcomeFail, 1, out), StartedAt: time.Now().Add(-2 * time.Hour)},
		{RequirementID: failed.ID, Fingerprint: failed.Fingerprint(), BaseFrom: requirements.BaseFromTask, CodeChanged: true,
			Fallback: true, NewTests: true, TestFiles: []requirements.ProofFile{file, {Path: file.Path + ".golden", Status: "D"}},
			Before: side(requirements.OutcomePass, 0, ""), After: side(requirements.OutcomePass, 0, ""),
			StartedAt: time.Now().Add(-90 * time.Minute)},
	} {
		p.Outcome, p.Summary = requirements.DecideProof(p)
		if _, err := db.RecordRequirementProofs(statedb.ProofRecord{RunID: "run_layout_proof", ExecutorID: s.Device,
			ProvedBy: s.Email, TaskID: 7}, []requirements.Proof{p}); err != nil {
			t.Fatal(err)
		}
	}
	manual, err := db.AddRequirement(requirements.Requirement{Title: s.RiskTaskTitle, Priority: requirements.PriorityMust,
		Description: layoutLong("Reviewed against", s.URL)}, s.Email)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordRequirementVerdict(manual.ID, requirements.VerdictFulfilled, layoutLong("Checked on", s.Device), s.Email); err != nil {
		t.Fatal(err)
	}
	// The Traceability view (Task 20465): the done task and the running one
	// implement the failing must, the running one the manual must too, and
	// the commit-to-task trace links commits with the fixture's long names to
	// them; the failing must's proofs name task 7, which the plan never held.
	ps, err := state.Load(primary)
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range ps.Plan.Tasks {
		switch task.ID {
		case 1:
			task.Requirements = []int{failed.ID}
		case 4:
			task.Requirements = []int{failed.ID, manual.ID}
		}
	}
	if err := ps.Save(); err != nil {
		t.Fatal(err)
	}
	if err := trace.WriteTraceJSON(primary, &trace.TraceMap{Entries: []trace.TraceEntry{
		{Hash: "1234567abcdef0123456789abcdef0123456789", Subject: layoutLong("feat("+s.Tag+"):", s.TaskTitle, "(Task 1)"),
			MatchedTaskID: 1, Confidence: trace.ConfidenceHigh},
		{Hash: "89abcdef01234567", Subject: layoutLong("fix:", s.RunningTaskTitle, s.URL, "(Task 4)"),
			MatchedTaskID: 4, Confidence: trace.ConfidenceMedium},
	}}); err != nil {
		t.Fatal(err)
	}
	if s.DraftTitle == "" {
		return
	}
	draft := requirements.Requirement{Title: s.DraftTitle, Priority: requirements.PriorityShould,
		Tags:        []string{"observability_ingest_pipeline_backpressure_alerts_rollout_26", "drafted"},
		Description: layoutLong("Pages", s.Email, "\n\n"+requirements.AcceptanceHeading+"\n-", s.URL, "answers 503 within 200 ms"),
		Tests:       []requirements.Test{{Command: layoutLong("make load-test TARGET="+s.RepoPath, "DEVICE="+s.Device)}},
	}
	if _, err := db.AddDraftRequirements([]requirements.Requirement{draft, {Title: s.DraftTitle}}, s.Email,
		statedb.DraftOrigin{Source: "text", Via: "dashboard", ExecutorID: s.Device}); err != nil {
		t.Fatal(err)
	}
}
