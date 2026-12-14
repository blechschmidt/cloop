package ui

import (
	_ "embed"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// serverSource is the full Go source of pkg/ui/server.go, embedded at build
// time so the architectural tests can grep it without depending on the test
// process's working directory (other tests in the package call t.Chdir into
// temp dirs).
//
//go:embed server.go
var serverSource string

// providerCallsSource is pkg/ui/provider_calls.go — separate from server.go
// because Go's `embed` directive does not accept multiple paths. We need
// it because the `provider_call` WebSocket broadcast lives in this file
// (not server.go), and the architectural drift tests would otherwise miss
// it as a "dead" frontend handler.
//
//go:embed provider_calls.go
var providerCallsSource string

// executorsAPISource is pkg/ui/executors_api.go, for the same reason: the
// `executor_update` broadcast (Task 20160) lives there, and without it the
// drift tests would call the frontend's handler dead code.
//
//go:embed executors_api.go
var executorsAPISource string

// executorSandboxAPISource is pkg/ui/executor_sandbox_api.go (Task 20307).
// Embedded for both reasons at once: it broadcasts `executor_update` when an
// admin changes an executor's containment, and its one handler is registered
// without a method prefix — so the route-drift tests have to read the handler
// body to learn that it accepts GET, PUT and POST.
//
//go:embed executor_sandbox_api.go
var executorSandboxAPISource string

// executorPolicyAPISource is pkg/ui/executor_policy_api.go (Task 20310).
// Embedded for the same two reasons as the file above: it broadcasts
// `executor_update` when an admin changes an executor's ceiling or access list,
// and each of its two handlers is registered without a method prefix — one
// handler serves the read and the write, so the verbs it accepts are
// discoverable only from its body.
//
//go:embed executor_policy_api.go
var executorPolicyAPISource string

// virtualExecutorsAPISource is pkg/ui/virtual_executors_api.go (Task 20345),
// embedded for the same two reasons: it broadcasts `executor_update`, and its
// two handlers are registered without a method prefix, so the verbs each one
// accepts are discoverable only from its body.
//
//go:embed virtual_executors_api.go
var virtualExecutorsAPISource string

// firewallAPISource is pkg/ui/firewall_api.go (Task 20363), embedded for the
// same two reasons: it broadcasts `executor_update` when a device's firewall
// changes, and its two handlers are registered without a method prefix.
//
//go:embed firewall_api.go
var firewallAPISource string

// historySource is pkg/ui/history.go (Task 20384), embedded for the same two
// reasons: it sends `history_append`, and handleEventHistory is registered
// without a method prefix, so the verbs it accepts are discoverable only from
// its body.
//
//go:embed history.go
var historySource string

// executorLabelsSource is pkg/ui/executor_labels.go (Task 20432), embedded for
// the same two reasons: it broadcasts `executor_update` and `secrets_update`,
// and handleExecutorLabels is registered without a method prefix, so the verbs
// it accepts are discoverable only from its body.
//
//go:embed executor_labels.go
var executorLabelsSource string

// chatAPISource is pkg/ui/chat_api.go (Task 20536): handleChat and
// handleChatHistory are registered without a method prefix, so the verbs they
// accept are discoverable only from their bodies.
//
//go:embed chat_api.go
var chatAPISource string

// auditAPISource is pkg/ui/audit_api.go, for the same reason again: the
// `audit_append` broadcast (Task 20167) lives there.
//
//go:embed audit_api.go
var auditAPISource string

// secretsAPISource is pkg/ui/secrets_api.go, for the same reason again: the
// `secrets_update` broadcast (Task 20171) lives there.
//
//go:embed secrets_api.go
var secretsAPISource string

// installScriptSource is pkg/ui/install_script.go (Task 20172). Unlike the
// files above it carries no broadcast — it is embedded because /install.sh is
// registered without a method prefix, so TestMutatingRoutesRequireMutating-
// Permissions has to read the handler body to learn which verbs it accepts.
//
//go:embed install_script.go
var installScriptSource string

// tokensAPISource is pkg/ui/tokens_api.go (Task 20175). Embedded for the same
// reason as install_script.go: the file carries no broadcast, but it holds
// three registered handlers whose accepted verbs the route-drift tests read
// out of the handler bodies.
//
//go:embed tokens_api.go
var tokensAPISource string

// sessionsAPISource is pkg/ui/sessions_api.go (Task 20176). Embedded for the
// same reason as tokens_api.go: it carries no broadcast, but its handlers are
// registered routes whose accepted verbs the route-drift tests read out of the
// handler bodies.
//
//go:embed sessions_api.go
var sessionsAPISource string

// quotasAPISource is pkg/ui/quotas_api.go (Task 20182). Embedded for the same
// reason as tokens_api.go — its handlers are registered routes whose bodies
// the route-drift tests read — and additionally because
// TestNonAdminCannotRaiseOwnQuotaThroughAnyRoute scans handler bodies for
// calls that write a quota, which is only sound if the file holding them is
// actually in the scanned corpus.
//
//go:embed quotas_api.go
var quotasAPISource string

//go:embed cost_api.go
var costAPISource string

// offboardAPISource is pkg/ui/offboard_api.go (Task 20261). Embedded for the
// same reason as tokens_api.go: its handler is a registered route whose
// accepted verbs the route-drift tests read out of the handler body.
//
//go:embed offboard_api.go
var offboardAPISource string

// reproduceAPISource is pkg/ui/reproduce_api.go (Task 20221). Embedded for the
// same reason as tokens_api.go: it carries no broadcast, but its four handlers
// are registered routes whose accepted verbs the route-drift tests read out of
// the handler bodies.
//
//go:embed reproduce_api.go
var reproduceAPISource string

// ledgerAPISource is pkg/ui/ledger_api.go (Task 20224). Embedded for the same
// reason as tokens_api.go — its two handlers are registered routes whose
// accepted verbs the route-drift tests read out of the handler bodies — and
// because both call broadcastStateDiff, which the broadcast-reachability scan
// would otherwise miss.
//
//go:embed ledger_api.go
var ledgerAPISource string

// retentionAPISource is pkg/ui/retention_api.go (Task 20229). Embedded for the
// same reason as ledger_api.go: its handler is a registered route whose
// accepted verbs the route-drift tests read out of the handler body.
//
//go:embed retention_api.go
var retentionAPISource string

// executorDetailAPISource is pkg/ui/executor_detail_api.go (Task 20244).
// Embedded for the same reason as retention_api.go: its handler is a
// registered route, so the route-drift and authz tests have to be able to read
// the verbs its body accepts.
//
//go:embed executor_detail_api.go
var executorDetailAPISource string

// executorsInventorySource is pkg/ui/executors_inventory.go (Task 20230). It
// carries no route, but it does broadcast — a device reconnecting on a new build
// pushes an executor update — so it belongs in the scan for broadcast sites.
//
//go:embed executors_inventory.go
var executorsInventorySource string

// versionAPISource is pkg/ui/version_api.go (Task 20249). It carries no
// broadcast, but it registers GET /api/version, and the route-drift tests read
// the accepted verbs out of the handler body.
//
//go:embed version_api.go
var versionAPISource string

// telemetryAPISource is pkg/ui/telemetry_api.go (Task 20251). It carries no
// broadcast, but it registers four routes — two public ingest, two audit.read
// reads — and the route-drift and authz tests read the accepted verbs and the
// declared permissions out of the handler bodies.
//
//go:embed telemetry_api.go
var telemetryAPISource string

// openAPIAPISource is pkg/ui/openapi_api.go (Task 20257). It carries no
// broadcast, but it registers GET /api/openapi.json, and the route-drift and
// authz tests read the accepted verbs out of the handler body.
//
//go:embed openapi_api.go
var openAPIAPISource string

// attachAPISource is pkg/ui/attach_api.go (Task 20265). It registers the two
// live-sandbox-attach routes and runs its own WebSocket, so the route-drift and
// authz scans both need it.
//
//go:embed attach_api.go
var attachAPISource string

// requestsAPISource is pkg/ui/requests_api.go (Task 20271). It registers the
// six self-service access-request routes and broadcasts a secrets update on
// every mutation, so the route-drift, authz and broadcast scans all need it.
//
//go:embed requests_api.go
var requestsAPISource string

// ciAPISource is pkg/ui/ci_api.go, the CI/CD federation endpoints (Task
// 20278): the OIDC exchange, the Anthropic relay, and the RBAC-gated
// allowlist CRUD behind the Settings panel.
//
//go:embed ci_api.go
var ciAPISource string

// suggestAPISource is pkg/ui/suggest_api.go (Task 20342): the suggestions
// panel's three handlers, all registered without a method prefix — so the
// authz scan reads their bodies to learn the verbs — and the per-project
// `suggest_status` broadcast.
//
//go:embed suggest_api.go
var suggestAPISource string

// membersSource is pkg/ui/members.go (Task 20366): the members_update
// broadcast an open Members card refreshes on, and the access_withdrawn
// message a socket is closed with when its identity loses the project.
//
//go:embed members.go
var membersSource string

// diskFloorSource is pkg/ui/diskfloor.go (Task 20381): the hub_disk nudge the
// admin banner re-reads /api/me on when the hub's state volume crosses its
// free-space floor.
//
//go:embed diskfloor.go
var diskFloorSource string

// adoptAPISource is pkg/ui/adopt_api.go (Task 20389): the request a running
// run adopts this hub's build on.
//
//go:embed adopt_api.go
var adoptAPISource string

// streamCredentialsSource is pkg/ui/stream_credentials.go (Task 20398): the
// credential_ended message a stream is closed with when the session or token
// that opened it ends.
//
//go:embed stream_credentials.go
var streamCredentialsSource string

// approvalsAPISource is pkg/ui/approvals_api.go, which broadcasts
// approvals_update when a token starts waiting, is approved or revoked (Task
// 20427).
//
//go:embed approvals_api.go
var approvalsAPISource string

// routesSource is pkg/ui/routes.go, which holds the declarative route table
// (Task 20164). Routes moved out of server.go when registration started
// carrying a required permission, so the architectural tests that scan for
// registered endpoints read them from here.
//
//go:embed routes.go
var routesSource string

//go:embed device_forwarders.go
var deviceForwardersSource string

// hubHealthSource is pkg/ui/hubhealth.go (Task 20434): the hub_health nudge
// the header's indicator and the Hub health panel re-read the report on.
//
//go:embed hubhealth.go
var hubHealthSource string

// requirementsAPISource is pkg/ui/requirements_api.go (Task 20458): the
// requirements_update push the Requirements tab rereads its list on.
//
//go:embed requirements_api.go
var requirementsAPISource string

// requirementsTraceSource is pkg/ui/requirements_trace_api.go (Task 20465):
// the requirements_coverage push the Overview's Spec coverage card draws and
// the Traceability view rereads its rows on.
//
//go:embed requirements_trace_api.go
var requirementsTraceSource string

// knowledgePushSource is pkg/ui/knowledge_push.go (Task 20473): the
// knowledge_source push Settings → Knowledge sources and a project's
// Knowledge tab redraw a source's card on.
//
//go:embed knowledge_push.go
var knowledgePushSource string

// projectMoveViewSource is pkg/ui/projectmove_view.go (Task 20496): the
// project_move push the Move dialog draws a move's steps on.
//
//go:embed projectmove_view.go
var projectMoveViewSource string

// readersPushSource is pkg/ui/readers_push.go (Task 20503): the
// project_readers push a project's Readers section redraws its lists on.
//
//go:embed readers_push.go
var readersPushSource string

// egressPushSource is pkg/ui/egress_config_push.go (Task 20542): the
// project_egress push to each dashboard showing a project.
//
//go:embed egress_config_push.go
var egressPushSource string

// billingPushSource is pkg/ui/billing_push.go (Task 20530): the billing push
// the Billing tab redraws a customer's month on.
//
//go:embed billing_push.go
var billingPushSource string

// budgetSharesSource is pkg/ui/budget_shares.go (Task 20535): the
// budget_shares push an open Budget tab re-reads the caller's shares on.
//
//go:embed budget_shares.go
var budgetSharesSource string

// schedulesAPISource is pkg/ui/schedules_api.go (Task 20546): the
// schedules_update push an open Schedules section reads its list again on.
//
//go:embed schedules_api.go
var schedulesAPISource string

// openRouterAPISource is pkg/ui/openrouter_api.go (Task 20551): the
// openrouter_key push the OpenRouter key views redraw on.
//
//go:embed openrouter_api.go
var openRouterAPISource string

// allUISources concatenates every Go source the architectural tests need
// to scan for WebSocket broadcast sites. Adding a new file with a
// `wsMessage{Type: ...}` site should mean adding it both here and as a
// new //go:embed directive above.
func allUISources() string {
	return serverSource + "\n" + providerCallsSource + "\n" + executorsAPISource + "\n" + projectMoveViewSource +
		"\n" + auditAPISource + "\n" + secretsAPISource + "\n" + installScriptSource +
		"\n" + tokensAPISource + "\n" + sessionsAPISource + "\n" + quotasAPISource +
		"\n" + offboardAPISource +
		"\n" + reproduceAPISource + "\n" + ledgerAPISource + "\n" + retentionAPISource +
		"\n" + executorsInventorySource + "\n" + executorDetailAPISource +
		"\n" + versionAPISource + "\n" + telemetryAPISource +
		"\n" + openAPIAPISource + "\n" + costAPISource +
		"\n" + attachAPISource +
		"\n" + requestsAPISource +
		"\n" + ciAPISource +
		"\n" + executorSandboxAPISource +
		"\n" + executorPolicyAPISource +
		"\n" + firewallAPISource +
		"\n" + historySource +
		"\n" + executorLabelsSource +
		"\n" + suggestAPISource +
		"\n" + membersSource +
		"\n" + diskFloorSource +
		"\n" + adoptAPISource +
		"\n" + streamCredentialsSource +
		"\n" + approvalsAPISource +
		"\n" + deviceForwardersSource +
		"\n" + hubHealthSource +
		"\n" + requirementsAPISource +
		"\n" + requirementsTraceSource +
		"\n" + knowledgePushSource +
		"\n" + readersPushSource +
		"\n" + egressPushSource +
		"\n" + billingPushSource +
		"\n" + budgetSharesSource +
		"\n" + schedulesAPISource +
		"\n" + openRouterAPISource
}

// dashboardSource is the whole dashboard front end — the rendered index.html
// shell, app.css, the error boundary, every panel JS fragment, and the deferred
// scripts with the markup they mount (Task 20386) — joined in the order the
// browser sees them.
//
// Before Task 20174 this was a single `dashboardHTML` string constant in
// server.go, and these tests grepped it directly. The front end now lives in
// pkg/ui/assets/ as separate files (see static.go), so the tests reassemble it:
// every invariant below is a property of the front end as a whole, not of any
// one file, and splitting the assertions per-file would let a handler move
// between fragments and silently escape the check.
var dashboardSource = func() string {
	a := loadAssets()
	// The rendered page with its comments, like the script and stylesheet
	// below: these tests read the front end as written (the served page has
	// its comments stripped since Task 20363, and several tests here use one
	// as a landmark).
	return a.renderedPage + "\n" + a.css + "\n" + a.boundary + "\n" + a.bundle + "\n" + deferredSource()
}()

// deferredSource is every deferred script as written, in deferredScripts
// order. Since Task 20386 the Settings and admin tabs and the executor dialogs
// carry their markup in these, so an invariant about the page's markup has to
// read them too — a grep of index.html alone would pass on a dialog that moved.
func deferredSource() string {
	a := loadAssets()
	var b strings.Builder
	for _, d := range deferredScripts {
		b.WriteString(a.deferred[d.token].raw)
		b.WriteString("\n")
	}
	return b.String()
}

// Frontend behaviour is impossible to assert
// end-to-end from Go without a real browser, but the *structural* invariants
// that matter most (and that have regressed repeatedly — Tasks 163, 168,
// 20033, 20065, 20408) can be checked by parsing the embedded source:
//
//   1. The HTML is well-formed enough to load.
//   2. Every control names a registered action. Markup carries no code since
//      Task 20408: an element names an action in data-action (a click) or
//      data-action-<event>, and the bundle's dispatcher (00-core.js) looks it
//      up in ACTIONS, which act() and direct ACTIONS.name assignments fill —
//      or, for mouseenter and the drag events, in that event's own table,
//      which only actOn('event', …) fills. A name nobody registered for its
//      event throws on every press. Inline handlers are gone altogether, and
//      csp_gate_test.go keeps them gone.
//   3. Every `getElementById('foo')` references either a literal `id="foo"`
//      in the HTML or an ID that is created dynamically in JS via
//      `<el>.id = 'foo'`. A getElementById against a vanished ID is the
//      typical signature of a deleted-DOM-with-zombie-JS bug.
//   4. Every WebSocket type the backend broadcasts has a frontend case
//      handler — drift here means silent UX regressions.
//   5. Every /api/* URL referenced from the frontend is a registered route.

// actionRefRe matches a control naming an action, in markup or in a JS string
// that builds markup: data-action="name" or data-action-<event>="name", the
// quote optionally escaped. data-action="" is a boundary, not a name.
var actionRefRe = regexp.MustCompile(`data-action(?:-([a-z]+))?=\\?"([A-Za-z_$][\w$]*)"`)

// passingEvents are the event types 00-core.js keeps a table of their own for
// (PASSING): what the pointer or a drag sets off without the user aiming at
// the element runs only an action registered for that event.
var passingEvents = map[string]bool{
	"mouseenter": true, "dragstart": true, "dragover": true, "dragleave": true, "drop": true, "dragend": true,
}

// actionKey is how the registry gate names an action: its name for ACTIONS,
// "event:name" for an entry of an event's own table.
func actionKey(event, name string) string {
	if passingEvents[event] {
		return event + ":" + name
	}
	return name
}

// registeredActions returns the names the bundle registers: act('name', …),
// which also leaves the function on window, and ACTIONS.name = … for an action
// nothing else calls — and, keyed "event:name", actOn('event', 'name', …).
func registeredActions(bundle string) map[string]bool {
	out := map[string]bool{}
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`\bact\('([A-Za-z_$][\w$]*)'`),
		regexp.MustCompile(`\bACTIONS\.([A-Za-z_$][\w$]*)\s*=`),
	} {
		for _, m := range re.FindAllStringSubmatch(bundle, -1) {
			out[m[1]] = true
		}
	}
	for _, m := range regexp.MustCompile(`\bactOn\('([a-z]+)', '([A-Za-z_$][\w$]*)'`).FindAllStringSubmatch(bundle, -1) {
		out[m[1]+":"+m[2]] = true
	}
	return out
}

// referencedActions returns every action name the page's markup and the JS
// that builds markup use, with one place each is named, for messages.
func referencedActions(source string) map[string]string {
	out := map[string]string{}
	for _, m := range actionRefRe.FindAllStringSubmatchIndex(source, -1) {
		event := ""
		if m[2] >= 0 {
			event = source[m[2]:m[3]]
		}
		name := actionKey(event, source[m[4]:m[5]])
		if _, ok := out[name]; !ok {
			lo, hi := m[0]-40, m[1]+20
			if lo < 0 {
				lo = 0
			}
			if hi > len(source) {
				hi = len(source)
			}
			out[name] = strings.TrimSpace(source[lo:hi])
		}
	}
	return out
}

// extractWindowExposures returns the set of identifiers the bundle puts on
// window: `window.<name> = ...` assignments and act('<name>', ...), which
// leaves the function there for the code and tests that call it by name.
func extractWindowExposures(js string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`window\.([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=`),
		regexp.MustCompile(`\bact\('([a-zA-Z_$][a-zA-Z0-9_$]*)'`),
	} {
		for _, m := range re.FindAllStringSubmatch(js, -1) {
			out[m[1]] = struct{}{}
		}
	}
	return out
}

// findIIFEBoundsForMainScript returns the [start, end) byte offsets of the
// main `(function() { 'use strict'; ... })();` wrapper inside the bundle.
// Functions defined *inside* this range with bare `function fn(...)` syntax
// are not on window; markup reaches the ones it needs through the action
// registry (Task 20408).
//
// We find this by anchoring on the literal `'use strict';` marker the main
// IIFE opens with. The error-boundary IIFE that precedes it doesn't use
// `'use strict';` on its own line, so the anchor is unambiguous.
func findIIFEBoundsForMainScript(html string) (int, int, bool) {
	marker := "(function() {\n'use strict';"
	start := strings.Index(html, marker)
	if start < 0 {
		return 0, 0, false
	}
	i := start + len("(function() {\n")
	depth := 1
	for i < len(html) && depth > 0 {
		c := html[i]
		switch c {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				if i+3 < len(html) && html[i:i+4] == "})()" {
					return start, i + 4, true
				}
				return start, i + 1, true
			}
		}
		i++
	}
	return start, i, depth == 0
}

// TestDashboard_BasicWellFormedness sanity-checks the embedded dashboard
// HTML — DOCTYPE, balanced top-level tags, and the major panel containers
// that the JS unconditionally pokes into.
func TestDashboard_BasicWellFormedness(t *testing.T) {
	if !strings.HasPrefix(dashboardSource, "<!DOCTYPE html>") {
		t.Fatal("dashboard must start with <!DOCTYPE html>")
	}
	pairs := []struct{ open, close string }{
		{"<html", "</html>"},
		{"<head>", "</head>"},
		{"<body>", "</body>"},
	}
	for _, p := range pairs {
		o := strings.Count(dashboardSource, p.open)
		c := strings.Count(dashboardSource, p.close)
		if o != c {
			t.Errorf("unbalanced %s/%s: open=%d close=%d", p.open, p.close, o, c)
		}
	}
	openScript := strings.Count(dashboardSource, "<script")
	closeScript := strings.Count(dashboardSource, "</script>")
	if openScript != closeScript {
		t.Errorf("unbalanced <script> tags: open=%d close=%d", openScript, closeScript)
	}
	requiredIDs := []string{
		"tab-overview", "tab-tasks", "tab-kanban", "tab-replay",
		"tab-provider-calls", "tab-analytics", "tab-deps",
	}
	for _, id := range requiredIDs {
		if !strings.Contains(dashboardSource, `id="`+id+`"`) {
			t.Errorf("dashboard missing required tab id=%q", id)
		}
	}
}

// TestDashboard_EveryActionIsRegistered enforces the dispatcher's contract
// (Task 20408): every action a control names is registered, and every
// registered action is named by some control.
//
// The first direction is the old reachability gate's job in the new shape. A
// control naming an action nobody registered throws on every press — and
// before the dispatcher, a handler the bundle's IIFE kept to itself did the
// same, which is how Tasks 20033 and 20065 shipped dead buttons.
//
// The second keeps the registry from outliving its markup. ACTIONS is the
// whole of what markup can invoke, including markup somebody injected, so an
// entry no control uses is surface with no purpose.
func TestDashboard_EveryActionIsRegistered(t *testing.T) {
	set := loadAssets()
	registered := registeredActions(set.bundle)
	if len(registered) < 100 {
		t.Fatalf("only %d registered actions found; the dashboard has ~180, so the registry pattern "+
			"has drifted from registeredActions and this gate has gone vacuous", len(registered))
	}
	referenced := referencedActions(dashboardSource)
	var missing, unused []string
	for name, where := range referenced {
		if !registered[name] {
			missing = append(missing, name+"   ("+where+")")
		}
	}
	for name := range registered {
		if _, ok := referenced[name]; !ok {
			unused = append(unused, name)
		}
	}
	sort.Strings(missing)
	sort.Strings(unused)
	if len(missing) > 0 {
		t.Errorf("%d control(s) name an action nobody registers — pressing one throws:\n  %s\n"+
			"Register it with act('name', fn, argsOf) beside the function, or ACTIONS.name = "+
			"function(ev) {…} for an action nothing else calls; one named \"event:name\" — mouseenter "+
			"or a drag event — with actOn('event', 'name', fn, argsOf), which no click can reach.",
			len(missing), strings.Join(missing, "\n  "))
	}
	if len(unused) > 0 {
		t.Errorf("%d registered action(s) no control names: %s\nEvery entry is something injected "+
			"markup could invoke; remove the ones nothing uses.", len(unused), strings.Join(unused, ", "))
	}
}

// TestDashboard_GetElementById_AllIDsExist verifies that every literal
// `getElementById('foo')` either matches an `id="foo"` somewhere in the
// HTML or is created dynamically via `<el>.id = 'foo'`. A ghost ID
// is a strong signal that a panel was removed but a JS reference was
// not — the kind of dead-code bug a UI test suite should catch.
func TestDashboard_GetElementById_AllIDsExist(t *testing.T) {
	gei := regexp.MustCompile(`getElementById\(['"]([a-zA-Z0-9_-]+)['"]\)`)
	idAttr := regexp.MustCompile(`\bid="([a-zA-Z0-9_-]+)"`)
	dynID := regexp.MustCompile(`\.id\s*=\s*['"]([a-zA-Z0-9_-]+)['"]`)

	defined := map[string]bool{}
	for _, m := range idAttr.FindAllStringSubmatch(dashboardSource, -1) {
		defined[m[1]] = true
	}
	for _, m := range dynID.FindAllStringSubmatch(dashboardSource, -1) {
		defined[m[1]] = true
	}

	missing := map[string]bool{}
	for _, m := range gei.FindAllStringSubmatch(dashboardSource, -1) {
		if !defined[m[1]] {
			missing[m[1]] = true
		}
	}
	if len(missing) > 0 {
		ids := make([]string, 0, len(missing))
		for id := range missing {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		t.Errorf("getElementById references %d ID(s) that are neither "+
			"declared via id=\"...\" in HTML nor created dynamically via "+
			"el.id=\"...\":\n  %s\nThe panel may have been removed but the "+
			"JS reference left behind.", len(ids), strings.Join(ids, "\n  "))
	}
}

// TestDashboard_SwitchTabExposedAndAllTargetsExist verifies the tab-switching
// contract holds: every tab a control or a call switches to — a
// `switchTab('name')` call, or data-action="switchTab" with data-arg="name" —
// has a matching `tab-name` panel in the HTML, and switchTab is a registered
// action. A renamed tab without a corresponding panel rename produces a
// silent no-op when clicked.
func TestDashboard_SwitchTabExposedAndAllTargetsExist(t *testing.T) {
	if !strings.Contains(dashboardSource, `act('switchTab', function`) {
		t.Fatal("switchTab is not registered as an action — every tab button would throw")
	}
	tabs := map[string]struct{}{}
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`switchTab\(['"]([a-zA-Z0-9_-]+)['"]\)`),
		regexp.MustCompile(`data-action=\\?"switchTab\\?" data-arg=\\?"([a-zA-Z0-9_-]+)`),
	} {
		for _, m := range re.FindAllStringSubmatch(dashboardSource, -1) {
			tabs[m[1]] = struct{}{}
		}
	}
	if len(tabs) < 15 {
		t.Fatalf("found %d tab targets; the dashboard has ~21 tabs, so the patterns have drifted", len(tabs))
	}
	for tab := range tabs {
		if !strings.Contains(dashboardSource, `id="tab-`+tab+`"`) {
			t.Errorf("switchTab(%q) called but no <div id=\"tab-%s\"> exists "+
				"— tab click will appear as a no-op", tab, tab)
		}
	}
}

// TestDashboard_ServedAtRoot smoke-tests the actual HTTP path: GET / must
// 200 with the dashboard body. This catches handler-registration
// regressions that the static-string tests can't.
func TestDashboard_ServedAtRoot(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, 0, "")
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET / status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("GET / Content-Type = %q, want text/html…", ct)
	}
}

// TestDashboard_MainIIFEHasUseStrict verifies the wrapper IIFE the bundle's
// helpers live in still exists: it is what keeps them off window, where only
// the functions act() registers are put, and why markup reaches code through
// the action registry rather than by name.
func TestDashboard_MainIIFEHasUseStrict(t *testing.T) {
	_, _, ok := findIIFEBoundsForMainScript(dashboardSource)
	if !ok {
		t.Fatalf("main script IIFE (anchored on `'use strict';`) not found — " +
			"if you intentionally removed the IIFE wrapper, delete this test " +
			"AND the reachability test, since both rely on the IIFE invariant.")
	}
}

// readServerSource returns the embedded pkg/ui/server.go source so tests can
// grep the Go side (the wsMessage{Type:…} broadcaster sites and
// mux.HandleFunc routes) alongside the front-end sources.
func readServerSource(t *testing.T) string {
	t.Helper()
	if serverSource == "" {
		t.Fatal("server.go embed is empty — build configuration may have changed")
	}
	return serverSource
}

// extractWSBroadcastTypes returns every literal string used in the source as
// `wsMessage{Type: "<name>", ...}`. Those are the types the backend pushes to
// connected clients (over both WebSocket and SSE).
func extractWSBroadcastTypes(src string) map[string]struct{} {
	re := regexp.MustCompile(`wsMessage\{\s*Type:\s*"([a-zA-Z0-9_]+)"`)
	out := map[string]struct{}{}
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		out[m[1]] = struct{}{}
	}
	return out
}

// extractRealtimeCaseHandlers returns every `case '<name>':` label found in
// the source. We rely on the convention that realtime types are lowercase
// snake_case and never include digits, which distinguishes them from the
// status-color switches (`'done'`, `'in_progress'`, …) that also share the
// file. Status-only labels are filtered via a denylist in the caller.
func extractRealtimeCaseHandlers(src string) map[string]struct{} {
	re := regexp.MustCompile(`case '([a-z_]+)':`)
	out := map[string]struct{}{}
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		out[m[1]] = struct{}{}
	}
	return out
}

// TestDashboard_WSBroadcastTypesHandled enforces that every WebSocket event
// type the backend broadcasts is handled by the frontend's realtime switch.
// Drift here means real-time UX silently regresses — a new server-side event
// is published, every client receives it, and the switch falls through with
// no action. Caught the missing `task_stuck` handler on first run.
func TestDashboard_WSBroadcastTypesHandled(t *testing.T) {
	broadcast := extractWSBroadcastTypes(readServerSource(t))
	handled := extractRealtimeCaseHandlers(dashboardSource)
	if len(handled) == 0 {
		t.Fatal("no `case '…':` labels found in the front end — dashboardSource " +
			"is not picking up the JS fragments, which would make this test pass " +
			"vacuously")
	}

	// Status strings and other case-labels that aren't realtime event types.
	// These appear in render() helpers (status colors, label maps, format
	// switches) and would never be valid realtime types.
	denylist := map[string]bool{
		"done": true, "in_progress": true, "failed": true, "skipped": true,
		"timed_out": true, "pending": true,
		"pass": true, "warn": true, "fail": true,
		"feature": true, "bug": true, "refactor": true, "doc": true, "infra": true,
		"low": true, "medium": true, "high": true,
		"ticket": true, "pr": true, "issue": true, "other": true,
	}
	filteredHandled := map[string]struct{}{}
	for k := range handled {
		if !denylist[k] {
			filteredHandled[k] = struct{}{}
		}
	}

	var missing []string
	for k := range broadcast {
		if _, ok := filteredHandled[k]; !ok {
			missing = append(missing, k)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("backend broadcasts WebSocket types that the frontend does not "+
			"handle in handleRealtimeMsg — events are silently dropped:\n  %s\n"+
			"Add a `case '%s':` branch to handleRealtimeMsg in pkg/ui/server.go.",
			strings.Join(missing, "\n  "), missing[0])
	}
}

// routeTablePatternRe matches the Pattern field of a routeSpec literal in
// routes.go, capturing the path with any method prefix stripped.
var routeTablePatternRe = regexp.MustCompile(`Pattern:\s*"(?:[A-Z]+\s+)?(/[^"]+)"`)

// extractRegisteredRoutes returns every URL literal declared in the route
// table. Method prefixes ("GET ", "POST ", ...) are stripped so the returned
// set contains canonical paths like "/api/tasks" or "/api/tasks/{id}".
//
// src is accepted (rather than reading routesSource directly) so callers can
// keep passing a concatenation of sources; the pattern regex only matches
// routes.go's table syntax either way.
func extractRegisteredRoutes(src string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, m := range routeTablePatternRe.FindAllStringSubmatch(src+"\n"+routesSource, -1) {
		out[m[1]] = struct{}{}
	}
	return out
}

// liveRouteTablePaths returns the path of every route the server actually
// registers, read from routeTable() itself rather than from source text.
//
// The source scan above only sees routes written as literals in server.go and
// routes.go. routeTable() also splices in feature tables kept beside their
// handlers — executorUpgradeRoutes, iconRoutes — and a scan of two files
// cannot see those, so a frontend call to a route that works reported as a 404
// in waiting: /api/fleet/autoupdate did, on every CI run from Task 20331 on.
// The table is what registerRoutes walks, so reading it answers "is this
// served?" the way the mux will.
func liveRouteTablePaths() map[string]struct{} {
	out := map[string]struct{}{}
	for _, rs := range (&Server{}).routeTable() {
		pattern := rs.Pattern
		if i := strings.IndexByte(pattern, ' '); i >= 0 {
			pattern = strings.TrimSpace(pattern[i+1:]) // "GET /api/x" → "/api/x"
		}
		out[pattern] = struct{}{}
	}
	return out
}

// extractFrontendAPICalls returns the set of `/api/...` URL paths the frontend
// JS references via api(), fetch(), pUrl(), new EventSource, or new
// WebSocket. Templated portions (`'/api/tasks/' + id`) are normalised to a
// `{id}` placeholder so they can be matched against the registered patterns.
func extractFrontendAPICalls(src string) map[string]struct{} {
	out := map[string]struct{}{}
	// Concatenation form first, so we can drop the bare literal afterwards:
	// '/api/tasks/' + id  → record "/api/tasks/{id}"  (and the prefix
	// '/api/tasks/' must be removed from the literal set below, since
	// it isn't actually a callable endpoint on its own).
	concatPrefixes := map[string]bool{}
	re2 := regexp.MustCompile(`['"](/api/[a-zA-Z0-9/_-]+/)['"]\s*\+`)
	for _, m := range re2.FindAllStringSubmatch(src, -1) {
		out[m[1]+"{id}"] = struct{}{}
		concatPrefixes[m[1]] = true
	}
	// Direct literal: "/api/foo" inside any string context.
	re := regexp.MustCompile(`['"](/api/[a-zA-Z0-9/_-]+)['"]`)
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		if concatPrefixes[m[1]] {
			continue // already represented by the {id} form
		}
		out[m[1]] = struct{}{}
	}
	return out
}

// routeMatches returns true if `call` (e.g. "/api/tasks/{id}") is served by
// the registered route `route` (e.g. "/api/tasks/{id}"). Both can contain
// `{param}` placeholders.
func routeMatches(call, route string) bool {
	if call == route {
		return true
	}
	pat := regexp.QuoteMeta(route)
	pat = regexp.MustCompile(`\\\{[a-zA-Z0-9_]+\\\}`).ReplaceAllString(pat, `[^/]+`)
	// Also normalise the call so {id} inside it matches `[^/]+` in the route.
	callPat := regexp.QuoteMeta(call)
	callPat = regexp.MustCompile(`\\\{[a-zA-Z0-9_]+\\\}`).ReplaceAllString(callPat, `[^/]+`)
	// Two regexes are equivalent if they match each other's literal forms.
	if ok, _ := regexp.MatchString("^"+pat+"$", call); ok {
		return true
	}
	if ok, _ := regexp.MatchString("^"+callPat+"$", route); ok {
		return true
	}
	return false
}

// TestDashboard_APIEndpoints_AllRegistered verifies every `/api/...` URL the
// frontend hits is served by a registered route. A frontend call to a route
// that doesn't exist surfaces as a 404 only when the affected button is
// clicked — exactly the kind of silent rot a UI test suite should flag. The
// reverse direction (server routes never called) is intentionally NOT
// asserted: many endpoints are only invoked from optional flows or from
// sub-paths the regex can't catch.
func TestDashboard_APIEndpoints_AllRegistered(t *testing.T) {
	routes := extractRegisteredRoutes(readServerSource(t))
	for r := range liveRouteTablePaths() {
		routes[r] = struct{}{}
	}
	calls := extractFrontendAPICalls(dashboardSource)
	if len(calls) == 0 {
		t.Fatal("no /api/… call sites found in the front end — dashboardSource " +
			"is not picking up the JS fragments, which would make this test pass " +
			"vacuously")
	}

	// Endpoints called as `'/api/foo/' + id + '/bar'` — these come out of
	// the extractor as "/api/foo/{id}" but the trailing segment is lost.
	// List them here so the test stays useful without making the call
	// extractor much more complex.
	knownDynamic := []string{
		"/api/tasks/{id}/blocker",
		"/api/tasks/{id}/details",
		"/api/replay-runs/{id}",
		"/api/provider-calls/{id}",
		"/api/provider-calls/{id}/replay",
		"/api/projects/{idx}/run",
		"/api/projects/{idx}/stop",
		"/api/kb/{id}",
		// The real route is POST /api/leases/{id}/revoke; the extractor
		// truncates the call at the interpolated id, so the truncated form is
		// what has to be listed here.
		"/api/leases/{id}",
		// POST /api/scim/credentials/{id}/rotate and …/revoke (Task 20415),
		// truncated the same way.
		"/api/scim/credentials/{id}",
	}
	for _, r := range knownDynamic {
		routes[r] = struct{}{}
	}
	// Endpoints called from non-JS surfaces (e.g. the SSE event stream
	// `/api/events`) that nonetheless appear as literals; nothing to do.

	var unmatched []string
	for c := range calls {
		// Skip URL fragments that aren't real endpoints (e.g. "/api/" alone).
		if c == "/api/" {
			continue
		}
		found := false
		for r := range routes {
			if routeMatches(c, r) {
				found = true
				break
			}
		}
		if !found {
			unmatched = append(unmatched, c)
		}
	}
	sort.Strings(unmatched)
	if len(unmatched) > 0 {
		t.Errorf("frontend references %d API endpoint(s) with no matching "+
			"mux.HandleFunc registration — clicks will surface as 404s:\n  %s",
			len(unmatched), strings.Join(unmatched, "\n  "))
	}
}

// TestDashboard_NoDuplicateTabIDs guards against accidental id clashes that
// snap getElementById and the tab-switching contract.
func TestDashboard_NoDuplicateTabIDs(t *testing.T) {
	re := regexp.MustCompile(`\bid="(tab-[a-zA-Z0-9_-]+)"`)
	seen := map[string]int{}
	for _, m := range re.FindAllStringSubmatch(dashboardSource, -1) {
		seen[m[1]]++
	}
	var dupes []string
	for id, n := range seen {
		if n > 1 {
			dupes = append(dupes, id)
		}
	}
	sort.Strings(dupes)
	if len(dupes) > 0 {
		t.Errorf("duplicate tab id(s) in dashboard HTML — switchTab will "+
			"surface only the first match:\n  %s", strings.Join(dupes, "\n  "))
	}
}

// TestDashboard_SingleMainIIFE verifies there is exactly one main IIFE
// wrapper (the one anchored on `'use strict';`). If a second one creeps in,
// the reachability test silently splits its coverage in half because each
// IIFE has its own scope.
func TestDashboard_SingleMainIIFE(t *testing.T) {
	count := strings.Count(dashboardSource, "(function() {\n'use strict';")
	if count != 1 {
		t.Errorf("expected exactly one main `'use strict';` IIFE wrapper, found %d", count)
	}
}

// extractSSEEventNames returns every literal `Event` field set in
// `sseEvent{Event: "<name>", ...}` constructions in the source. Plain
// `sseEvent{Data: ...}` (no Event field) maps to the default browser
// "message" channel and is intentionally not surfaced as a typed event.
func extractSSEEventNames(src string) map[string]struct{} {
	re := regexp.MustCompile(`sseEvent\{\s*Event:\s*"([a-zA-Z0-9_]+)"`)
	out := map[string]struct{}{}
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		out[m[1]] = struct{}{}
	}
	return out
}

// extractHandleRealtimeMsgCases returns the set of `case '<name>':` labels
// inside the *frontend* `handleRealtimeMsg` switch — the dispatcher that
// receives WebSocket / SSE envelopes. Restricting the scan to that one
// function avoids false positives from unrelated case-labels elsewhere
// (event-log glyph maps, status-color switches, etc.) that share the
// `case '...':` syntax but have nothing to do with realtime messaging.
func extractHandleRealtimeMsgCases(src string) map[string]struct{} {
	out := map[string]struct{}{}
	const sig = "function handleRealtimeMsg("
	start := strings.Index(src, sig)
	if start < 0 {
		return out
	}
	end := len(src)
	if rel := strings.Index(src[start+len(sig):], "\nfunction "); rel >= 0 {
		end = start + len(sig) + rel
	}
	body := src[start:end]
	re := regexp.MustCompile(`case '([a-z_]+)':`)
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		out[m[1]] = struct{}{}
	}
	return out
}

// TestDashboard_NoDeadFrontendWSCases is the *reverse* direction of
// TestDashboard_WSBroadcastTypesHandled. It catches case labels in the
// frontend's realtime switch that no broadcast site in the backend ever
// emits — dead handlers that survive renames or speculative wiring.
//
// Caught the dead `case 'plan_complete':` on first run: the orchestrator
// only ever emits `plan_complete` to the webhook channel and the persisted
// event log, never as a `wsMessage{Type: "plan_complete"}`, so the case
// branch in the frontend is unreachable.
//
// Allowed exceptions:
//   - `error`: emitted client-side when the WS layer hands us a malformed
//     message — there is no server-side broadcast to match against.
//
// The denylist mirrors the one in TestDashboard_WSBroadcastTypesHandled
// (status-color/label switches that aren't event types).
func TestDashboard_NoDeadFrontendWSCases(t *testing.T) {
	// allUISources includes provider_calls.go where the `provider_call`
	// broadcast lives — without it that case would be flagged as dead.
	allSrc := allUISources()
	wsBroadcast := extractWSBroadcastTypes(allSrc)
	sseBroadcast := extractSSEEventNames(allSrc)
	// Restrict to cases inside handleRealtimeMsg so we don't flag the
	// many unrelated `case '...':` labels in event-log glyph maps and
	// status-color switches.
	handled := extractHandleRealtimeMsgCases(dashboardSource)
	if len(handled) == 0 {
		t.Fatal("extractHandleRealtimeMsgCases returned no cases — the " +
			"function name or signature may have changed; update the regex " +
			"in extractHandleRealtimeMsgCases.")
	}

	clientOnly := map[string]bool{
		// Emitted client-side when the WS layer hands us a malformed
		// message — there is no server-side broadcast to match against.
		"error": true,
	}

	emitted := map[string]struct{}{}
	for k := range wsBroadcast {
		emitted[k] = struct{}{}
	}
	for k := range sseBroadcast {
		emitted[k] = struct{}{}
	}

	var dead []string
	for k := range handled {
		if clientOnly[k] {
			continue
		}
		if _, ok := emitted[k]; !ok {
			dead = append(dead, k)
		}
	}
	sort.Strings(dead)
	if len(dead) > 0 {
		t.Errorf("frontend handleRealtimeMsg handles %d case label(s) that "+
			"no backend broadcast site emits — these branches are unreachable "+
			"dead code:\n  %s\n"+
			"Either: (a) delete the `case '<name>':` branch from "+
			"handleRealtimeMsg, OR (b) add a `wsMessage{Type: \"<name>\", ...}` "+
			"broadcast at the appropriate event site (e.g. plan completion).\n"+
			"If the case label is intentionally client-only (like 'error'), "+
			"add it to the clientOnly allowlist in this test.",
			len(dead), strings.Join(dead, "\n  "))
	}
}

// TestDashboard_NoEvalNoDocumentWrite catches three classes of footgun that
// have no business in a defensively-rendered single-page dashboard:
//
//   - `eval(...)` / `new Function(...)` — arbitrary code execution from a
//     string. Banned outright; the dashboard never needs them.
//   - `document.write(...)` — destroys the document if invoked after load
//     and is incompatible with our IIFE / addEventListener architecture.
//
// We grep the front-end sources rather than serverSource because these
// patterns only matter inside the dashboard JS, not in Go code that happens
// to mention them.
func TestDashboard_NoEvalNoDocumentWrite(t *testing.T) {
	checks := []struct {
		name string
		re   *regexp.Regexp
		why  string
	}{
		{
			name: "eval(",
			re:   regexp.MustCompile(`\beval\s*\(`),
			why:  "eval executes arbitrary strings as code; never appropriate in the dashboard",
		},
		{
			name: "new Function(",
			re:   regexp.MustCompile(`\bnew\s+Function\s*\(`),
			why:  "Function constructor is eval in disguise; same risk profile",
		},
		{
			name: "document.write(",
			re:   regexp.MustCompile(`\bdocument\.write\s*\(`),
			why:  "document.write after page load wipes the document; incompatible with our SPA model",
		},
	}
	for _, c := range checks {
		if locs := c.re.FindAllStringIndex(dashboardSource, -1); len(locs) > 0 {
			first := locs[0][0]
			line := strings.Count(dashboardSource[:first], "\n") + 1
			t.Errorf("dashboard JS contains forbidden pattern %q at line ~%d "+
				"— %s. Found %d occurrence(s) total.",
				c.name, line, c.why, len(locs))
		}
	}
}

// extractProjectScopedRoutes returns the set of `/api/...` route paths whose
// HTTP handler resolves the working directory via `s.resolveWorkDir(r)` —
// i.e. the routes that read or write the *currently selected project's*
// state and therefore depend on the `?project_idx=N` query parameter to
// target the right tenant in multi-project mode.
//
// Discovery proceeds in two passes:
//  1. Build a path → handler-name map from the route table in routes.go.
//  2. For each handler, scan its function body (bounded by the next
//     top-level `func ` declaration) for a literal `s.resolveWorkDir(r)`
//     call. Handlers that do not reference resolveWorkDir are global.
//
// The scope is inferred from the handler body rather than read from the
// table's Scope field on purpose: the two are independent signals, and a
// route whose declared scope disagrees with what its handler actually reads
// is exactly the drift this test should surface.
func extractProjectScopedRoutes(src string) map[string]struct{} {
	routeRe := regexp.MustCompile(`Pattern:\s*"(?:[A-Z]+\s+)?(/api/[^"]+)",\s*Handler:\s*s\.([a-zA-Z]+),`)
	pathToHandler := map[string]string{}
	for _, m := range routeRe.FindAllStringSubmatch(routesSource, -1) {
		if _, exists := pathToHandler[m[1]]; !exists {
			pathToHandler[m[1]] = m[2]
		}
	}

	out := map[string]struct{}{}
	for path, handler := range pathToHandler {
		sig := "func (s *Server) " + handler + "("
		idx := strings.Index(src, sig)
		if idx < 0 {
			continue
		}
		end := len(src)
		if rel := strings.Index(src[idx+len(sig):], "\nfunc "); rel >= 0 {
			end = idx + len(sig) + rel
		}
		body := src[idx:end]
		if strings.Contains(body, "s.resolveWorkDir(r)") {
			out[path] = struct{}{}
		}
	}
	return out
}

// TestDashboard_ProjectScopedAPIs_UsePUrl enforces the architectural
// invariant that every frontend call to a project-scoped backend route
// wraps the URL in `pUrl(...)` so the `?project_idx=N` query parameter
// rides along in multi-project mode. Skipping pUrl silently routes the
// request to the default workspace — exactly the bug class behind Tasks
// 150, 152, 163, 168, 8000, 20013, 20018.
//
// "Project-scoped" is determined statically by looking at which handlers
// call `s.resolveWorkDir(r)`. The /api/state endpoint is the most common
// offender and has a small allowlist of intentional global usages
// (login probe, reconnect-time auth check, first-paint state load) — these
// have to be re-fetched per-project after the project context is known.
func TestDashboard_ProjectScopedAPIs_UsePUrl(t *testing.T) {
	projectScoped := extractProjectScopedRoutes(readServerSource(t))
	if len(projectScoped) == 0 {
		t.Fatal("extractProjectScopedRoutes returned no routes — the discovery " +
			"heuristic broke. Check that handlers still call s.resolveWorkDir(r) " +
			"and that mux.HandleFunc lines still match the regex.")
	}

	type allowed struct{ path, hint string }
	allowlist := []allowed{
		// Login probe — runs before any project is selected.
		{path: "/api/state", hint: "Bearer ' + token"},
		// WebSocket reconnect-time 401 probe; project state is refreshed
		// via run_state / resync events that fire shortly after.
		{path: "/api/state", hint: "detect auth failures"},
		// SSE-fallback reconnect probe — variant of the above.
		{path: "/api/state", hint: "SSE fallback reconnect probe"},
		// Single-project mode's initial state load, which runs before
		// `selectedProjectIdx` has been chosen, so pUrl would be a no-op.
		//
		// Multi-project mode no longer reaches this call at all: the roster is
		// the landing page, and a project's state arrives on the WebSocket when
		// one is opened. It used to be fetched here as the authentication probe
		// and the body discarded — 734 KB of the hub's own project, ahead of
		// the roster the page actually draws (Task 20280).
		{path: "/api/state", hint: "still needs the state document up front"},
	}
	allowedSite := func(path, line string) bool {
		for _, a := range allowlist {
			if a.path == path && strings.Contains(line, a.hint) {
				return true
			}
		}
		return false
	}

	type violation struct {
		path string
		line int
		text string
	}
	var bad []violation
	lines := strings.Split(dashboardSource, "\n")

	// Both regexes below are anchored on a literal `fetch(`, `api(` or
	// `apiMethod(`, so only a line containing one of those three substrings
	// can possibly match. Finding them once — rather than running two
	// regexes over all ~13k bundle lines for each of the ~100 project-scoped
	// routes — is what takes this test from 22s to under a second, and it is
	// a pure narrowing: every line the regexes could have matched is still
	// offered to them.
	//
	// The lookback window has to be captured here too. It is derived from
	// the full line sequence including the lines that are filtered out, so
	// it cannot be reconstructed from the candidates alone.
	const lookbackLines = 4
	type callSite struct {
		idx  int
		text string
		prev []string // up to 4 preceding non-empty lines, oldest first
	}
	var sites []callSite
	prev := make([]string, 0, lookbackLines)
	for i, line := range lines {
		if strings.Contains(line, "fetch(") ||
			strings.Contains(line, "api(") ||
			strings.Contains(line, "apiMethod(") {
			sites = append(sites, callSite{
				idx:  i,
				text: line,
				// Copied, because prev is reused and reslices in place.
				prev: append([]string(nil), prev...),
			})
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(prev) == lookbackLines {
			prev = prev[1:]
		}
		prev = append(prev, line)
	}

	for path := range projectScoped {
		callRe := regexp.MustCompile(
			`(?:fetch|api|apiMethod)\([^)]*['"]` +
				regexp.QuoteMeta(path) + `['"]`)
		var dynRe *regexp.Regexp
		if strings.Contains(path, "{") {
			prefix := path[:strings.Index(path, "{")]
			dynRe = regexp.MustCompile(
				`(?:fetch|api|apiMethod)\([^)]*['"]` +
					regexp.QuoteMeta(prefix) + `['"]\s*\+`)
		}
		// site.prev holds up to the last 4 non-empty lines, so an allowlist
		// hint placed anywhere within the immediately-preceding comment block
		// matches (some sites have a 2-3 line comment explaining why the
		// call is intentionally global).
		for _, site := range sites {
			matches := callRe.MatchString(site.text)
			if !matches && dynRe != nil {
				matches = dynRe.MatchString(site.text)
			}
			if !matches {
				continue
			}
			if strings.Contains(site.text, "pUrl(") {
				continue
			}
			isAllowed := allowedSite(path, site.text)
			for _, p := range site.prev {
				if allowedSite(path, p) {
					isAllowed = true
					break
				}
			}
			if isAllowed {
				continue
			}
			bad = append(bad, violation{path: path, line: site.idx + 1, text: strings.TrimSpace(site.text)})
		}
	}
	if len(bad) > 0 {
		sort.Slice(bad, func(i, j int) bool { return bad[i].line < bad[j].line })
		var msgs []string
		for _, v := range bad {
			msgs = append(msgs, "line "+itoaArch(v.line)+" ("+v.path+"): "+v.text)
		}
		t.Errorf("found %d frontend call(s) to project-scoped /api routes that "+
			"do not wrap the URL in pUrl(). In multi-project mode this routes "+
			"the request to the *default* workspace instead of the selected "+
			"project — the recurring root cause of Tasks 150/152/163/168/8000/"+
			"20013/20018:\n  %s\n"+
			"Fix: change `api('%s')` to `api(pUrl('%s'))`. If the call is "+
			"intentionally global (e.g. login probe), add it to the "+
			"allowlist in this test with a hint string from the call's line "+
			"(or from the comment immediately above the call).",
			len(bad), strings.Join(msgs, "\n  "), bad[0].path, bad[0].path)
	}
}

// itoaArch is a tiny helper so this test file doesn't pull in fmt just
// for %d formatting in TestDashboard_ProjectScopedAPIs_UsePUrl error
// messages. Suffixed with `Arch` to avoid colliding with the `itoa`
// already defined in ratelimit_test.go.
func itoaArch(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// TestDashboard_OrphanTabPanels is the reverse direction of
// TestDashboard_SwitchTabExposedAndAllTargetsExist: every `<div id="tab-X">`
// panel in the HTML must be reachable via at least one `switchTab('X')` call
// somewhere. A panel with no entry point is dead UI — bytes shipped to every
// client for nothing, and a strong signal that a tab was renamed (or its
// nav-button removed) without cleaning up the corresponding panel. The
// inverse of Tasks 20034/20127 (panels removed but JS still references them).
func TestDashboard_OrphanTabPanels(t *testing.T) {
	idRE := regexp.MustCompile(`\bid="tab-([a-zA-Z0-9_-]+)"`)
	// A call, or a control naming the action (Task 20408).
	switchREs := []*regexp.Regexp{
		regexp.MustCompile(`switchTab\(['"]([a-zA-Z0-9_-]+)['"]\)`),
		regexp.MustCompile(`data-action=\\?"switchTab\\?" data-arg=\\?"([a-zA-Z0-9_-]+)`),
	}

	panels := map[string]bool{}
	for _, m := range idRE.FindAllStringSubmatch(dashboardSource, -1) {
		panels[m[1]] = true
	}
	switched := map[string]bool{}
	for _, switchRE := range switchREs {
		for _, m := range switchRE.FindAllStringSubmatch(dashboardSource, -1) {
			switched[m[1]] = true
		}
	}

	var orphans []string
	for p := range panels {
		if !switched[p] {
			orphans = append(orphans, p)
		}
	}
	sort.Strings(orphans)
	if len(orphans) > 0 {
		t.Errorf("found %d <div id=\"tab-X\"> panel(s) with no matching "+
			"switchTab('X') call — dead UI shipped to every client:\n  %s\n"+
			"Either wire a nav button that calls switchTab(...), or delete "+
			"the orphaned panel.", len(orphans), strings.Join(orphans, "\n  "))
	}
}

// TestDashboard_NoDuplicateWindowAssignments catches the silent-shadow bug
// where the same global handler is assigned twice (e.g. an old definition
// is left behind when a new one is added). The second assignment overrides
// the first with no warning, which has historically caused "I just fixed
// this, why isn't it working" sessions when the live function turns out to
// be the wrong copy. A handful of intentional re-assignments live in DOM-
// ready callbacks; those are filtered out by the allowlist below.
func TestDashboard_NoDuplicateWindowAssignments(t *testing.T) {
	// Match `window.foo = ...` only when the assignment is at the *start*
	// of a statement (preceded by start-of-line or whitespace). This keeps
	// us from matching `obj.window.foo = ...` (no such pattern in the file
	// today, but defensive).
	re := regexp.MustCompile(`(?m)^\s*window\.([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=`)
	counts := map[string]int{}
	for _, m := range re.FindAllStringSubmatch(dashboardSource, -1) {
		counts[m[1]]++
	}
	// act('name', …) puts the function on window too (Task 20408), and a
	// second registration under one name shadows the first the same way;
	// so does a direct ACTIONS.name assignment beside it.
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`\bact\('([a-zA-Z_$][a-zA-Z0-9_$]*)'`),
		regexp.MustCompile(`\bACTIONS\.([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=`),
	} {
		for _, m := range re.FindAllStringSubmatch(dashboardSource, -1) {
			counts[m[1]]++
		}
	}

	// Allowlist for handlers that are intentionally reassigned (e.g. a
	// no-op default replaced by a real implementation when a feature
	// initialises). Add new entries deliberately, with a comment.
	allow := map[string]bool{
		// fetch is wrapped twice, and the two wrappers chain rather than
		// shadow: each captures the previous window.fetch and calls it.
		// errboundary.js installs the telemetry recorder first (it is a
		// separate <script>, so it runs before the bundle exists), then
		// 04-realtime.js wraps that to inject X-Client-ID. The composed
		// order is client-id → telemetry → native, so every request is
		// both tagged and recorded.
		//
		// A wrapper rather than instrumenting the api() helper because
		// api() is not a chokepoint: the bundle makes ~27 direct fetch
		// calls across ten fragments, and a trail that silently omitted
		// them would be most misleading exactly where a reader trusts it
		// — "the request was never made" when it was.
		"fetch": true,
	}

	var dupes []string
	for name, n := range counts {
		if n > 1 && !allow[name] {
			dupes = append(dupes, name)
		}
	}
	sort.Strings(dupes)
	if len(dupes) > 0 {
		t.Errorf("found %d window.X handler(s) assigned more than once — the "+
			"second assignment silently overrides the first, often with the "+
			"wrong implementation:\n  %s\nIf the duplicate is intentional, "+
			"add it to the allowlist in this test with a comment explaining "+
			"why the reassignment is correct.",
			len(dupes), strings.Join(dupes, "\n  "))
	}
}

// TestDashboard_PostHandlersBoundJSONBody verifies the architectural
// invariant from Task 20090: every POST/PUT/PATCH handler in the UI must
// call limitJSONBody before reading the body, otherwise a malicious or
// buggy client can OOM the daemon by streaming an unbounded payload.
//
// We can't enforce this with a vet check, so we grep the source: any
// handler that reads `r.Body` (via json.Decode, ioutil.ReadAll, or
// json.NewDecoder) must have a `limitJSONBody(` call earlier in the same
// function. The check is conservative — it allows handlers that don't
// touch r.Body at all, since those carry no risk.
func TestDashboard_PostHandlersBoundJSONBody(t *testing.T) {
	src := readServerSource(t)

	// Split the file into top-level functions by scanning for
	// `func (s *Server) handle...(` and tracking brace depth from the
	// first `{` after the signature. This is good enough for the
	// dashboard's hand-written handlers (no embedded structs with
	// methods, no anonymous funcs at top level).
	type fn struct {
		name string
		body string
	}
	var fns []fn
	sig := regexp.MustCompile(`func \(s \*Server\) (handle[A-Za-z0-9_]+)\(`)
	for _, idx := range sig.FindAllStringSubmatchIndex(src, -1) {
		name := src[idx[2]:idx[3]]
		// Find the opening brace after the signature.
		open := strings.Index(src[idx[1]:], "{")
		if open < 0 {
			continue
		}
		start := idx[1] + open
		depth := 0
		end := start
		for end < len(src) {
			switch src[end] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					end++
					goto done
				}
			}
			end++
		}
	done:
		fns = append(fns, fn{name: name, body: src[start:end]})
	}

	// Detect handlers that read the body without first calling limitJSONBody.
	bodyRead := regexp.MustCompile(`(json\.NewDecoder\(r\.Body\)|json\.Decode\(r\.Body|ioutil\.ReadAll\(r\.Body|io\.ReadAll\(r\.Body)`)
	limit := "limitJSONBody("
	var bad []string
	for _, f := range fns {
		if !bodyRead.MatchString(f.body) {
			continue
		}
		if !strings.Contains(f.body, limit) {
			bad = append(bad, f.name)
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Errorf("found %d handler(s) reading r.Body without calling "+
			"limitJSONBody — a malicious client can OOM the daemon by "+
			"streaming an unbounded payload:\n  %s\nAdd "+
			"`limitJSONBody(w, r, maxJSONBodyBytes)` before any "+
			"json.NewDecoder(r.Body) call.",
			len(bad), strings.Join(bad, "\n  "))
	}
}

// TestDashboard_ExecutorsPanelWired is the structural check for the Executors
// tab (Task 20160). The generic architectural tests above already cover
// reachability and ID existence; what they cannot express is that this
// particular feature is actually *assembled* — a nav button with no panel, or
// a panel whose loader is never called, passes every one of them.
//
// The pieces asserted here are the ones that would each silently disable the
// feature on their own:
//
//	nav button → panel → loader wired into switchTab → the three endpoints
//	the loader and its actions call → the WS event that keeps it live.
func TestDashboard_ExecutorsPanelWired(t *testing.T) {
	required := []struct {
		needle string
		why    string
	}{
		{`id="tab-executors"`, "the Executors tab panel is missing"},
		{`id="tbtn-executors"`, "the desktop nav button is missing"},
		{`id="mtbtn-executors"`, "the mobile nav button is missing"},
		{`id="execList"`, "the executor card container is missing"},
		{`id="execPolicyBanner"`, "the effective-mode banner is missing — the whole point " +
			"of the tab is that the host-execution mode is visible"},
		{`act('loadExecutors', function`, "the panel loader is not a registered action"},
		// The tab is deferred since Task 20456: its open(), which every visit
		// runs, reads the fleet through the bundle's loader.
		{`'risk-matrix', 'analytics', 'chat', 'assistant', 'replay', 'provider-calls', 'executors']`,
			"the Executors tab is not on DEFERRED_TABS, so opening it never fetches its panel"},
		{`function open() {
      window.loadExecutors();`, "the Executors panel's open() never loads the fleet"},
		{`case 'executor_update':`, "the WS event that keeps the panel live is not handled"},
		{`'/api/executors'`, "the panel never calls its list endpoint"},
		{`'/api/executors/enroll'`, "the enroll action never calls its endpoint"},
		{`'/api/executors/'`, "the revoke action never calls the delete endpoint"},
	}
	for _, r := range required {
		if !strings.Contains(dashboardSource, r.needle) {
			t.Errorf("%s (no %q in the dashboard)", r.why, r.needle)
		}
	}

	// The Executors tab is global; Task 20037's convention is that global tabs
	// are marked as such in the nav and excluded from the breadcrumb.
	if !strings.Contains(dashboardSource, `class="tab-btn global-tab" data-action="switchTab" data-arg="executors"`) {
		t.Error("the Executors nav button is not marked global-tab — it would render in " +
			"the per-project section and imply project scope it does not have")
	}
	// Membership rather than an exact-literal match on the whole array: the
	// assertion is about 'executors' being global, and pinning the entire
	// list makes every future tab addition fail this test for a reason that
	// has nothing to do with executors.
	if !globalTabsInclude(dashboardSource, "executors") {
		t.Error("'executors' is missing from GLOBAL_TABS — the header scope badge would " +
			"claim the tab shows project data, and the tab would be refused with no project open")
	}
}

// globalTabsInclude reports whether the bundle's GLOBAL_TABS array (00-core.js)
// lists tab: the one list the scope badge, the breadcrumb and the no-project
// guard read (Task 20508; it was updateScopeHint's own globalTabs before).
// Returns false when the declaration cannot be found at all, so a rename of
// the constant fails the callers rather than silently passing.
func globalTabsInclude(html, tab string) bool {
	for _, t := range globalTabsOf(html) {
		if t == tab {
			return true
		}
	}
	return false
}

// globalTabsOf returns GLOBAL_TABS as the bundle declares it, nil when the
// declaration is not there.
func globalTabsOf(html string) []string {
	m := regexp.MustCompile(`const GLOBAL_TABS = \[([^\]]*)\];`).FindStringSubmatch(html)
	if len(m) != 2 {
		return nil
	}
	var out []string
	for _, raw := range strings.Split(m[1], ",") {
		if t := strings.Trim(strings.TrimSpace(raw), `'"`); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// TestDashboard_ExecutorSelectorWired asserts the per-project half: the
// Overview page's execution target is a first-class, one-click setting rather
// than something an operator has to know a CLI command for.
func TestDashboard_ExecutorSelectorWired(t *testing.T) {
	required := []struct {
		needle string
		why    string
	}{
		{`id="executorCard"`, "the Overview executor card is missing"},
		{`id="statExecutor"`, "the executor card has no value element to render into"},
		{`data-action="openExecutorPickerModal"`, "the executor card is not clickable"},
		{`act('openExecutorPickerModal', function`, "the picker opener is not a registered action"},
		// The dialog is deferred/execpicker.js since Task 20456.
		{`panelAct('execpicker', 'open')`, "the picker opener never fetches the dialog"},
		{`h.mount({open, close, save}`, "the picker has no save handler"},
		{`id="executor-picker-overlay"`, "the picker modal is missing"},
		{`id="epExecutor"`, "the picker has no executor <select>"},
		{`'/api/projects/' + idx + '/executor'`, "saving the picker never calls the bind endpoint"},
	}
	for _, r := range required {
		if !strings.Contains(dashboardSource, r.needle) {
			t.Errorf("%s (no %q in the dashboard)", r.why, r.needle)
		}
	}

	// The card sits next to the provider card: both are stat cards on the
	// Overview grid, and the executor one must come after it so "what model"
	// and "where it runs" read as a pair.
	provider := strings.Index(dashboardSource, `id="providerCard"`)
	exec := strings.Index(dashboardSource, `id="executorCard"`)
	if provider < 0 || exec < 0 || exec < provider {
		t.Errorf("the executor card is not positioned next to the provider card "+
			"(providerCard at %d, executorCard at %d)", provider, exec)
	}

	// The Overview card's data does not ride the state diff — bindings live in
	// the control plane's database, not in project state — so the tab switch
	// has to fetch it explicitly or the card renders an em dash forever.
	if !strings.Contains(dashboardSource, `if (name === 'overview') loadExecutors();`) {
		t.Error("switchTab does not refresh the Overview executor card")
	}
}

// TestCommandPaletteActionsResolve checks that every entry in the command
// palette calls something that exists. Its Start run, Stop run, Run plan and
// Reset session entries called submitRun, submitStop and submitReset, which
// nothing defines, so choosing them threw a ReferenceError (found in Task
// 20386, whose palette entries had to keep working from a cold page).
func TestCommandPaletteActionsResolve(t *testing.T) {
	set := loadAssets()
	start := strings.Index(set.bundle, "const CMD_REGISTRY = [")
	if start < 0 {
		t.Fatal("18-shortcuts.js no longer declares CMD_REGISTRY; this gate reads it")
	}
	end := strings.Index(set.bundle[start:], "\n];")
	if end < 0 {
		t.Fatal("CMD_REGISTRY is not closed")
	}
	registry := set.bundle[start : start+end]
	actions := regexp.MustCompile(`action:\s*\(\)\s*=>\s*([A-Za-z_$][\w$]*)\(`).FindAllStringSubmatch(registry, -1)
	if len(actions) < 10 {
		t.Fatalf("found %d palette actions; the registry has ~20, so this gate has gone vacuous", len(actions))
	}
	exposed := extractWindowExposures(set.bundle)
	for _, a := range actions {
		name := a[1]
		if _, ok := exposed[name]; ok {
			continue
		}
		if regexp.MustCompile(`\bfunction ` + regexp.QuoteMeta(name) + `\(`).MatchString(set.bundle) {
			continue
		}
		t.Errorf("the command palette calls %s(), which the bundle does not define — choosing that "+
			"entry throws", name)
	}
}
