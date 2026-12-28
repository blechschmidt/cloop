package ui

// First-paint asset budget (Task 20289).
//
// The dashboard's eagerly-loaded set is everything a first-time visitor must
// pull down before the page can paint: index.html plus every stylesheet and
// script it references. That set has a habit of growing one <script> at a time,
// and each addition is individually defensible — which is how chart.js came to
// be fetched, parsed and compiled by every visitor on the way to first paint
// when its only consumers were five canvases on a tab most sessions never open.
//
// This gate makes that growth visible at the commit that causes it rather than
// months later in a profile, the way tests/docs gates the published nav and
// tests/arch gates orphaned packages.
//
// Note what is deliberately *not* here: a hand-maintained list of the eager
// assets. The set is derived from the served HTML itself, so moving a script
// out of the document (or back into it) changes the measured number
// automatically. A list would have to be remembered, and a stale one fails far
// from the file that broke it.

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// eagerWireBudgetBytes caps the gzip-encoded octets of the first-paint set.
//
// Wire bytes rather than decoded bytes because that is what a user on a slow
// link actually waits for, and because it is what the deployment serves: nginx
// in front of the hub passes these assets through as the hub emits them, so the
// number measured here is the number that crosses the network.
//
// Measured at 240,895 B (946,640 B decoded) immediately after Task 20289
// deferred chart.js, down from 308,554 B (1,145,442 B decoded); the ceiling was
// that figure plus ~8%
// headroom. The headroom is deliberately modest — enough to absorb ordinary
// panel growth and any jitter in compress/gzip's output across toolchain
// revisions, not enough to hide another 70 KiB library slipping into the head.
//
// Raising this is a legitimate thing to do, but it should be a decision with a
// reason in the commit message, not a reflex to make a red test green.
//
// Raised to 270,000 B by Task 20308, which added the single sign-on Settings
// panel: 5,550 B wire (14.5 KiB of JavaScript and 7.4 KiB of markup). The
// reason it is a raise rather than a deferral is worth recording, because the
// next person will face the same choice with less room than this one had:
//
//   - The 260,000 B ceiling was already spent. HEAD measured 259,025 B — 975 B
//     of headroom — so the budget had stopped being a brake on large additions
//     and become a tripwire for the next addition of any size.
//   - The prose above distinguishes "ordinary panel growth" from "another
//     70 KiB library". A Settings section with a role-mapping editor is the
//     former; for scale, the whole stylesheet is 23 KiB wire.
//   - Deferral — the remedy the failure message recommends first, and the right
//     one for an admin-only panel most sessions never open — is not cheap here.
//     The bundle is one IIFE and none of the shared helpers (api, apiMethod,
//     esc, toast, canGlobal) are on window, so a fragment fetched separately
//     runs at global scope where it can reach none of them. Doing it properly
//     means either widening the global surface or threading a helpers object
//     through a loader shim, which is a frontend refactor with its own
//     regression risk and does not belong in a task about configuring OIDC.
//   - The display-glasses front end does not pay for this: glasses.html does
//     not reference app.js, so bundle growth never reaches it.
//
// The new figure is the measurement plus ~2%, not ~8%, on purpose. That is
// ample for gzip jitter across toolchain revisions and deliberately too little
// for another panel — so the next addition here has to build the deferral path
// rather than move this number again.
//
// Raised to 270,500 B by Task 20320, and the paragraph above is the reason this
// one needs an explicit answer rather than a measurement.
//
// What it bought: 620 B wire. HEAD measured 269,641 B, leaving 359 B, so this
// did not fit. The bytes are errText() and normalizeAPIError() in 00-core.js,
// plus routing the Claude Code panel through api() instead of fetch().
//
// Why it is not the addition that comment was aimed at. That sentence is about
// panels — admin-only UI most sessions never open, which is deferrable in
// principle and was deferred in practice by naming a second hashed asset and
// fetching it on demand. These two functions are inside parseAPIResponse, which
// is the function every api() call already goes through before any panel exists.
// There is no later moment to load them at: the first response they have to
// normalise can arrive before the first tab is opened. Deferring them is not
// expensive here, it is not possible.
//
// And they are not a feature. The hub answers in two error dialects, and
// middleware — authorization, quota, rate limiting — produces the nested one, so
// every refusal a user most needs to read was reaching the DOM as the literal
// "[object Object]". Flattening it once here is what makes ~100 existing render
// sites correct without touching them; the alternative measured *larger*,
// because a wrapper at every call site costs more than one at the boundary.
//
// Trimming was done first and is in the figure: the prose on both functions is
// deliberately terse and points at claude_login_frontend_test.go for the
// rationale, which is why 620 B buys two functions and a panel conversion.
//
// The new slack is 239 B — tighter than what was inherited, on purpose. The
// next addition still has to build the deferral path.
//
// Raised to 271,850 B by Task 20326, which stopped the Claude Code caps panel
// re-fetching from render(): 1,120 B wire. HEAD measured 270,478 B, 22 B of
// headroom, so nothing of any size fitted.
//
// This raise is a different shape from the three above, and the difference is
// the justification. Those bought panels — new surface, deferrable in
// principle. This buys a *reduction*: a throttle, a project-key check and a
// focus guard, which together take the dashboard from ~54 requests/minute at
// /api/claudecode-limits down to one. The trade is bytes once against requests
// for as long as the tab is open, and it was measured in a browser both ways
// (18 requests in 20 s before, 1 in 60 s after).
//
// Deferral does not apply. The other raises could at least argue about loader
// shims; this code is called from render() by way of updateCCLimitsVisibility,
// so it has to be resident before the first project view paints. There is no
// later moment to fetch it at.
//
// The new slack is 230 B, held at the same order as the 239 B above — this
// raise does not reopen the room the previous one closed, and the deferral
// refactor named there is still the next frontend task.
//
// Raised to 272,750 B by Task 20329, which added host_interface passthrough:
// 675 B wire, all of it markup in the Secrets panel's two dialogs.
//
// Most of that is not the new kind. Three of the four fieldsets it adds are
// `local_repo`, `host_device` and the writable checkbox on the *grant* dialog,
// which were simply missing: SEC_GRANT_KINDS listed neither kind, so an
// operator could file an access *request* for a device and could not issue the
// grant that answers it. Minting a device inventory from the dashboard and then
// having to reach for the CLI to hand it out was the gap; this closes it.
//
// Deferral was considered and rejected on consistency grounds rather than on
// cost. The Secrets panel's markup is already resident in index.html in its
// entirety, so lifting out only the four newest fieldsets would leave the
// dialog split across two fetch paths for no measurable gain — 675 B is 0.25%
// of the set, and the panel's own two dialogs are ~40x that. The deferral that
// pays here is the whole panel, which is the refactor the 20326 note already
// names as next; this raise does not make that job larger.
//
// Trimming came first and is in the diff: the hint copy on all four new
// fieldsets was cut to the two facts an operator must not miss. It recovered
// 65 B, which is the honest measure of how little prose weighs after gzip and
// why the remaining bytes are structural.
//
// The new slack is 225 B, held at the same order as the two above.
//
// Raised to 274,000 B by Task 20328, which moved the list of hidden projects
// out of the Settings page and into a dialog: 1,231 B wire. HEAD measured
// 272,525 B, 225 B of headroom, so again nothing of any size fitted.
//
// What the bytes are. About a quarter is markup — one more overlay root, the
// dialog and the button that opens it — and the rest is the open/close pair,
// the count renderer, and splitting the old renderer in two so that filling the
// list and being *allowed* to fill it are separate decisions. It is not a panel:
// no new data, no new endpoint, no new tab. The prose was trimmed first and that
// is in the figure (the untrimmed version measured 1,725 B); the rationale it
// used to carry now lives in hidden_frontend_test.go, which is not served.
//
// Deferral does not apply, for the same reason as the raise above and more
// bluntly. This code is in 05-projects.js, which draws the projects grid — the
// landing page of a multi-project hub. It is resident before anything a user
// could click, so there is no later moment to fetch it at.
//
// Worth stating because it is the opposite of the usual trade: the change
// *removes* something from the page. Every hidden project's name and path used
// to be rendered into the Settings panel on every projects payload, open tab or
// not; now they reach the DOM only while the dialog is up. The bytes buy the
// mechanism that keeps them out.
//
// The new slack is 244 B, the same order as the 225 B, 230 B and 239 B above.
// This raise does not reopen the room any of them closed, and the deferral
// refactor named there is still the next frontend task.
//
// Raised to 279,300 B by Task 20340, which lets a project's write access to a
// GitHub repository be limited to particular branches. Two amounts, and only
// one of them is this task's:
//
//   - 2,781 B was already over the ceiling before it started. Task 20331 (the
//     executor auto-update controls, 2,749 B) and Task 20335 (the Claude 5
//     model entries, 276 B) grew the set past 274,000 B without raising it, so
//     this test had been red on main since 397e718 — measured at 6971ffa,
//     397e718 and b8ea005 in turn. Absorbing it here restores a green gate
//     rather than endorsing growth nobody justified; those bytes are recorded
//     so the next reader can see where they came from.
//   - 2,279 B is this task's: the branch field, its enforcement hint and the
//     inline editor on the Repository Access panel (32-githubapp.js), the
//     branch field in the Secrets grant and access-request dialogs, and the
//     one in the new-project dialog. The shipped comments were trimmed first
//     (320 B); the rest is markup and the user-facing text that says whether
//     a restriction is enforced on this hub, which is the point of the panel.
//
// Deferral does not apply for the reason given for Task 20326: the panel is on
// a project's Overview tab and renders with it.
//
// One measurement worth leaving for whoever builds the deferral path: 36% of the
// bundle's wire bytes are whole-line `//` comments. Stripping them at bundle
// time — which needs a lexer that knows when a line starts inside a template
// literal, since 114 backticks appear in the fragments — took the JS from
// 203,938 B to 130,775 B gzipped when measured on this tree. That is more than
// every raise recorded above put together.
//
// The new slack is 240 B, the same order as those above.
//
// Lowered to 217_100 B by Task 20341, which built that stripper. The served
// bundle now drops every whole-line `//` comment (jsstrip.go): 2,832 lines,
// 210,309 B → 137,367 B wire for app.js, with the line count preserved so
// browser stack traces still point at the concatenated source. The same task
// added the parallel-features UI (the Features panel, the feature banner and
// three dialogs: 6,929 B wire before stripping — 5,619 B of script, 954 B of
// markup, 356 B of style), so the measured set went from 279,060 B to
// 213,047 B.
//
// It is lowered rather than left, because a ceiling 66 KB above the page stops
// gating anything — the drift check below exists to say so. The new figure is
// the measurement plus ~2%, the margin the Task 20308 note settled on.
//
// The stripper refuses rather than guesses (see its file comment), and when it
// refuses the bundle ships with its comments — which this test would then
// report as a 72 KB regression. TestServedBundleIsStripped says why first.
//
// Raised to 217_550 B by Task 20355, which styled the dashboard's <select>
// boxes to match the page: 293 B wire. HEAD measured 217,016 B, 84 B of
// headroom, so it did not fit.
//
// What the bytes are. 292 B are app.css: one shared rule every select takes
// from the element rather than a class, a color-scheme per theme, and the
// open list drawn as page content where appearance: base-select exists. The
// other 14 B are the one-line guard in 18-shortcuts.js without which a key
// typed into that open list reached the page's shortcuts (`t` switched the
// theme mid-type-ahead, Escape closed the dialog behind the list); the markup
// shrank by 13 B, since three inline paddings that duplicated .filter-select
// were deleted rather than overridden.
//
// Deferral does not apply. Selects sit on the Tasks tab's filter bar and in
// the dialogs of the landing page, and a stylesheet that arrived later would
// paint each one natively first and restyle it a moment after: a visible
// flash on every load, which is the opposite of what the bytes are for.
//
// Trimming came first and is in the figure: .filter-select kept only the three
// properties that differ from the shared rule, and the rationale lives in
// select_style_browser_test.go, which is not served. CSS comments, unlike JS
// ones, still ship: 149 of them, ~17 KB decoded, ~7.6 KB wire at this commit.
// A CSS pass in jsstrip.go would repay this raise about 25 times over.
//
// The new slack is 241 B, the same order as the raises above.
//
// Lowered to 215_300 B by Task 20356, which built that CSS pass
// (cssstrip.go): the served stylesheet drops its comments, 150 of them,
// taking app.css from 24,148 B to 16,513 B wire with its line count kept.
// Chrome parses the sheet to the same 824 rules either way
// (TestStripCSSComments_MatchesChrome).
//
// The same task reworked the virtual-executor dialog's network settings into
// one choice with the firewall rules nested under it and read back as a
// sentence: 1,390 B wire, which the 241 B of slack could not hold. The pass
// paid for it five times over. Measured after both: 211,063 B.
//
// Lowered rather than left for the reason Task 20341 gave: a ceiling far above
// the page stops gating. The figure is the measurement plus ~2%, as there.
//
// Raised to 215_700 B by Task 20359, which re-landed silent sign-in renewal
// and the way back from a lapsed SSO session (Tasks 20322/20330): 2,370 B
// wire. HEAD measured 213,081 B, 2,219 B of headroom, so it did not fit.
//
// What the bytes are. 2,089 B are 32-renew.js: the scheduler that arms from
// /api/me, the hidden frame and its origin-checked listener, the one-shot
// renew-and-retry behind a 403 marked renewable, the 401 branch that sends an
// SSO user to the identity provider instead of the access-token prompt, its
// loop guard, and the view restore on the way back. The rest is 00-core.js
// routing 401s and 403s through it, and the banner's markup.
//
// Trimming came first and is in the figure: a warning ahead of the absolute
// session lifetime and a console status hook were cut (~630 B), since a lapsed
// session now comes back to the same view on its own. The rationale lives in
// renew_browser_test.go and signin_redirect_test.go, which are not served.
//
// Deferral does not apply, for the reason Task 20320 gave about
// parseAPIResponse: this code is on the response path of every api() call and
// of the boot probe in checkAuthAndInit. The first 401 can be the first
// response the page receives, and there is no later moment to fetch the code
// that answers it.
//
// The new slack is 249 B, the same order as the raises above.
//
// Task 20360 serves errboundary.js through the bundle's stripper: it was the
// one first-paint script still shipping its prose, 44% of its bytes. 4,939 B
// → 2,558 B wire, 84 comment lines blanked with the line count kept, and
// acorn agrees on every one (TestStripJSLineComments_MatchesAcorn). Measured
// after: 213,070 B.
//
// The ceiling stays where it was rather than following the measurement down.
// The same task re-lands three features that were finished but stranded off
// main (Tasks 20343, 20309 and 20311), and the 2,630 B this frees is the room
// they are measured against, each in its own commit below.
//
// Task 20343, the Add Task form's multi-line description box: 183 B, its
// markup and two app.css rules. Measured after: 213,253 B.
//
// Task 20309, dictation into the field that has the caret: 805 B, nearly all
// of it 15-voice.js. Trimmed first: the stranded version measured 1,226 B,
// and what went were checks against a DOM the browser already guarantees,
// not behaviour; the reasoning stays in whole-line comments, which are free.
// Measured after: 214,058 B.
//
// Task 20311, telemetry off unless switched on in Settings → Telemetry:
// 1,631 B. 1,025 B are the panel in 30-telemetry.js, 322 B its markup, 261 B
// the error boundary asking the hub before it sends anything — which has to be
// resident before the first error, so it cannot be deferred — and 23 B of
// app.css. Trimmed first, from 1,710 B: markup comments and prose, and the
// panel's DOM-building code. Measured after: 215,689 B.
//
// The new slack is 11 B. The three features cost 2,619 B and the stripping
// above freed 2,381 B, so the set is 238 B heavier than before this task. The
// next addition has to trim, defer, or raise this with a reason.
//
// Task 20362 adds the label for the state_not_persisted pause code — a run
// that stopped itself because the project database refused its writes. It is
// one line of pauseReasonLabels, which TestEveryPauseReasonCodeIsRenderable
// requires for every code, and it cannot be deferred: the status badge and the
// project cards render pause reasons on first paint. 15 B with the label as
// short as it still reads ("progress not saved"). Measured after: 215,704 B,
// so the ceiling moves by 20 B.
//
// Task 20363 serves index.html without its comments (htmlstrip.go), the last
// eager asset still shipping its prose: 162 comments, 7,283 B wire, and Chrome
// builds the same document from the stripped page
// (TestStripHTMLComments_MatchesChrome). Measured after: 208,421 B. The same
// task then adds the firewall panels — a device's dialog, the device's rules
// in the virtual-executor dialog, a project's card on the Overview — for
// 3,023 B: 2,930 B of script (23-firewall.js and the dialog's lines in
// 23-executors.js) and 93 B of markup. They are resident because the Overview
// card renders on first paint. Measured after: 211,444 B.
//
// The ceiling comes down to 213,000 B rather than staying at 215,720: the
// stripping is a saving, and keeping all of it as slack would let the next
// several additions through without anyone having to look. 1,556 B of slack.
//
// Lowered to 144_000 B by Task 20386, which did the refactor the notes above
// kept naming as next: the Settings and admin panels load on demand. At HEAD
// the set measured 211,971 B with 1,029 B of slack, and Tasks 20379 and 20360
// had each had to defer or strip something to fit their own few hundred bytes.
//
// What moved. The Settings, Budget, Secrets, Audit, Quotas and Telemetry tabs,
// markup and code, and the executor dialogs — history, sandbox, virtual
// executors, firewall, limits, access, enrollment, upgrades — are seven
// deferred scripts (static.go, deferredScripts), fetched the first time their
// tab or dialog opens. Their markup travels inside them, and mountPanel
// (01-overview.js) routes its data-act attributes, because a deferred script
// may not put a handler on window for an inline onclick to reach. What first
// paint renders stayed in the bundle: the Overview's executor, repository,
// firewall and caps cards, the Executors tab's list, the Tasks run bar, the
// header's own-quota badge and sign-out, and session renewal (32-renew.js).
//
// Measured after: 141,553 B — app.js 150,777 → 99,537 B and index.html
// 41,679 → 22,448 B wire; 932,832 → 608,308 B decoded. The deferred scripts
// add up to ~80 KB wire, paid once by the sessions that open those panels.
//
// The ceiling follows the measurement down, with 2,447 B (~1.7%) of slack:
// enough for gzip jitter and a label or two, not for a panel. The way to add
// one now exists and costs a <meta> and a mount call — a new Settings section
// or admin dialog belongs in a deferred script, and this gate is what says so.
//
// Task 20408 moved every inline handler to one delegated dispatcher, so the
// policy could drop 'unsafe-inline': 143,027 → 143,575 B wire. index.html lost
// 413 B (a data-action attribute is shorter than the handler it replaced, and a
// dialog's backdrop or a role=button's keys need no code at all); the bundle
// grew 577 B, nearly all of it the dispatcher and its registry in 00-core.js;
// the theme bootstrap became a 246 B asset of its own, and the error boundary
// binds its four buttons itself (126 B). The executor cards' admin actions —
// revoke, cordon, uncordon, drain — moved into deferred/execadmin.js to pay for
// it (565 B), as the dialogs before them. Then hover and drag events got tables
// of their own, so no click action can run on one, and mountPanel calls only a
// panel's own functions: 143,776 B. The ceiling stays: 224 B of slack.
//
// Task 20427 put the approvals badge in the header — the count of grant
// requests and API tokens waiting on the signed-in user, which has to be on
// screen before anything is opened: 580 B wire, 515 B of app.js
// (33-approvals.js and the realtime cases that move it) and 65 B of
// index.html. The set measured 143,956 B at HEAD, 44 B of slack, so the
// Timeline tab moved onto DEFERRED_TABS to pay for it, markup and code
// (deferred/timeline.js): 2,472 B. Measured after: 142,064 B. The ceiling
// stays: 1,936 B of slack.
//
// Task 20434 put the hub-health indicator beside it — shown to an
// administrator while one of the hub doctor's checks fails, so it too has to be
// on screen before anything is opened. The Settings panel it opens is a
// deferred script (deferred/hubhealth.js), and what stays resident is the
// badge's refresh: 450 B wire, 381 B of app.js (34-hubhealth.js, the realtime
// case and the reconnect refresh) and 69 B of index.html (the badge and the
// panel's <meta>). The set measured 142,920 B at HEAD; 143,370 B after. The
// ceiling stays: 630 B of slack.
//
// Lowered to 114_800 B by Task 20456, which did for the tabs what Task 20386
// did for Settings: every tab but Overview, Tasks and Projects loads on its
// first open. At HEAD the set measured 143,358 B, 642 B under the ceiling, and
// app.js carried the code of eleven tabs most sessions never open.
//
// What moved. Activity, Kanban, Knowledge Base, Dependencies, Risk Matrix,
// Analytics, Chat, Assistant, Replay and Provider Calls — markup and code, ten
// bundle fragments — and the Executors tab's list, its auto-upgrade bar and
// its card actions out of 23-executors.js are eleven deferred scripts on
// DEFERRED_TABS; the Overview's execution-target picker is a twelfth
// (execpicker.js), fetched on the first press of its card. What first paint
// renders stayed: the Overview's executor and caps cards, loadExecutors (which
// draws the Executors list through panelIf where that tab has loaded), and
// 11-timeline.js, whose run controls the Overview and the Tasks run bar use. A
// broadcast reaches a tab through panelIf, which never fetches, and every
// tab's open() reads its data afresh, so an event that came before the tab's
// code did is not lost.
//
// Measured after: 112,524 B — app.js 100,687 → 76,909 B and index.html
// 22,413 → 15,357 B wire; 612,140 → 471,903 B decoded. The twelve scripts add
// up to 41,143 B wire, each paid once by the sessions that open its tab.
//
// The ceiling follows the measurement down, plus 2,276 B (~2%) of slack, the
// margin the notes above settled on: room for gzip jitter and a label or two,
// not for a tab. A new tab or panel belongs in a deferred script.
//
// Task 20465 put a Spec coverage card on the Overview, drawn on first paint
// like the cards beside it: its markup, its renderer and loader, the
// requirements_coverage case and its SSE name — 342 B wire. The Traceability
// view it opens is in the Requirements tab's deferred script. The set measured
// 113,901 B at HEAD; 114,243 B after. The ceiling stays: 557 B of slack.
//
// Task 20473's knowledge panels are three deferred scripts — the Knowledge tab,
// Settings → Knowledge sources and a task's citations — so first paint carries
// only what reaches them: two tab buttons and a panel, three <meta>s, the
// knowledge_source case and its SSE name, the details' citations hook and a
// palette entry. 239 B: 114,482 B after. The ceiling stays: 318 B of slack.
//
// Task 20489 found the set at exactly 114,800 B and added four Claude models
// to the pickers and their prices to the cost card's table. It paid for them
// by building both Claude pickers from one list of IDs, with each label spelled
// out from its ID, and by writing the price table without column padding:
// 114,728 B after. The ceiling stays: 72 B of slack.
//
// Task 20496 put a Move to… button on the Overview's executor card, a moving
// line and a held Run on a project's card, the Run gate on the Overview and
// the Tasks run bar, the project_move case and the dialog's <meta>: 398 B on a
// set that measured 114,656 B. The dialog itself is deferred/projectmove.js.
// It paid with two pieces of a task's details that only some tasks show, each
// now a deferred script fetched when it is needed: the review gate's verdict
// (deferred/tdreview.js, fetched for a task that has one) and the Reproduce
// press (deferred/reproduce.js, fetched when the button is pressed). Opening a
// task's details fetches nothing new. 114,380 B after. The ceiling stays: 420 B
// of slack.
//
// Task 20508 offers a project's tabs only while a project is open: a class on
// <body>, one stylesheet rule, three wrappers in the markup, a guard in
// switchTab, a mark on the palette's hub-wide entries, and a boot that waits
// for a real project list. It took out more than it put in: the card grid the
// Overview drew with no project selected — markup and renderer, unreachable
// once the Overview is a project's tab only — and the two inline lists of
// global tabs, now one. The set measured 114,389 B at HEAD; 114,087 B after.
// The ceiling stays: 713 B of slack.
//
// Task 20511 lets a person attach input files for a task's agent. The upload
// itself, the drop zone and the input-file list are in the attachments panel's
// deferred script; first paint carries the Add Task bar's Files button and its
// hidden picker, the two actions that count and hand over what was picked, and
// a task's details asking for the panel for someone who may add files as well
// as for a task that has some: 236 B on a set that measured 114,089 B, so
// 114,325 B after. The ceiling stays: 475 B of slack.
//
// Task 20534 gave every view an address: the address bar names the project,
// tab and task on screen, Back and Forward walk the views, and a project's
// card links to it. That has to be on first paint — a link is opened by boot,
// and every tab switch writes the address — and cost 525 B: the router in
// 00-core.js, the task details' entry, the card's link and its stylesheet
// line. The set measured 114,346 B at HEAD. It paid with what the addresses
// made redundant — the view a sign-in round trip kept in session storage,
// which the address it returns to now carries — and by moving the sandbox
// terminal a running task's Attach opens, markup and code, to
// deferred/attach.js: 1,265 B. 113,218 B after. The ceiling stays: 1,582 B of
// slack.
//
// Task 20530 added the Billing tab: its two buttons, its <meta>, its place in
// GLOBAL_TABS and DEFERRED_TABS, the billing case of the realtime handler and
// the line that shows the tab when /api/me names a face — 264 B on a set that
// measured 113,241 B. Its view and dialogs are deferred/billing.js. The task
// asked that first paint not grow, so it paid by moving the Kanban board's own
// rules, which only that tab's markup uses, out of app.css into
// deferred/kanban.js: 112,956 B after. The ceiling stays: 1,844 B of slack.
//
// Task 20546 put a project's schedules on its Tasks tab. First paint carries
// the section's heading and its Show button, the <meta> naming its script, the
// badge a scheduled task's row wears, the schedules_update case of the realtime
// handler and the two lines that keep the section on the open project: 242 B on
// a set that measured 113,253 B. The section, its dialog and their styles are
// deferred/schedules.js, fetched when the section is first opened or a badge
// pressed — never by opening the Tasks tab. 113,495 B after. The ceiling stays:
// 1,305 B of slack.
//
// Task 20560 draws what agents write as the Markdown it is. What reads and draws
// it is deferred/markdown.js, 9.6 KB wire, fetched for the first text there is to
// draw. First paint carries the mark on each place that holds such a text, the
// function that hands those to the script, and its <meta>: 136 B on a set that
// measured 114,238 B. 114,374 B after. The ceiling stays: 426 B of slack.
const eagerWireBudgetBytes = 114_800

// eagerAsset is one member of the first-paint set.
type eagerAsset struct {
	name    string
	wire    int // octets as served: gzip when the asset compresses, else identity
	decoded int // octets after gunzip — what the parser and compiler chew through
}

// collectEagerAssets returns the served page plus every asset it references
// from a src= or href= attribute, which is exactly the set a browser fetches
// without being asked. An asset named only from a data attribute or a <meta>
// (as the deferred chart library now is) is not in it, because nothing fetches
// it until code decides to.
func collectEagerAssets(t *testing.T) []eagerAsset {
	t.Helper()
	set := loadAssets()

	served := func(a *staticAsset) (wire, decoded int) {
		if a.gz != nil {
			return len(a.gz), len(a.raw)
		}
		return len(a.raw), len(a.raw)
	}

	w, d := served(set.page)
	out := []eagerAsset{{name: "/ (index.html)", wire: w, decoded: d}}

	seen := map[string]bool{}
	for _, m := range assetRefRe.FindAllStringSubmatch(set.page.contents, -1) {
		url := m[1]
		if seen[url] {
			continue // referenced twice; the browser fetches it once
		}
		seen[url] = true
		a := set.byPath[url]
		if a == nil {
			t.Fatalf("the served page references %s, which resolves to no asset — "+
				"a browser would 404 on it", url)
		}
		w, d := served(a)
		out = append(out, eagerAsset{name: url, wire: w, decoded: d})
	}
	return out
}

// TestStaticAssets_FirstPaintBudget fails when the eagerly-loaded set outgrows
// its ceiling, and says which asset is responsible.
func TestStaticAssets_FirstPaintBudget(t *testing.T) {
	assets := collectEagerAssets(t)
	if len(assets) < 4 {
		t.Fatalf("only %d eager assets found (%v); the page is not assembled, so "+
			"this budget would pass vacuously", len(assets), assets)
	}

	totalWire, totalDecoded := 0, 0
	for _, a := range assets {
		totalWire += a.wire
		totalDecoded += a.decoded
	}

	sort.Slice(assets, func(i, j int) bool { return assets[i].wire > assets[j].wire })
	var table strings.Builder
	for _, a := range assets {
		fmt.Fprintf(&table, "\n  %-46s %8d B wire  %9d B decoded", a.name, a.wire, a.decoded)
	}

	// Always reported, so `go test -v -run FirstPaintBudget ./pkg/ui/` is the
	// one command that answers "what does a first paint cost today" — both for
	// tuning the ceiling below and for checking a change did what it claimed.
	t.Logf("first-paint set: %d B wire, %d B decoded (ceiling %d B wire):%s",
		totalWire, totalDecoded, eagerWireBudgetBytes, table.String())

	if totalWire > eagerWireBudgetBytes {
		t.Errorf("the first-paint asset set is %d B over its %d B budget "+
			"(%d B wire, %d B decoded).\n"+
			"Every visitor pays this before the dashboard can paint, including "+
			"the display-glasses front end and every session that never leaves "+
			"Projects or Tasks.\n"+
			"Largest first — the one at the top is where the growth is:%s\n\n"+
			"If the new bytes belong to a panel most sessions never open, load "+
			"them on demand instead: name the asset in a <meta> and fetch it "+
			"from the panel, as ensureChartLib does for chart.js (Task 20289). "+
			"If they genuinely belong on first paint, raise "+
			"eagerWireBudgetBytes and say why in the commit message.",
			totalWire-eagerWireBudgetBytes, eagerWireBudgetBytes,
			totalWire, totalDecoded, table.String())
	}

	// A budget that has drifted far below the ceiling is a budget that stopped
	// gating. This is not a failure — shrinking the front end is the goal — but
	// it should be noticed and the ceiling brought down with it.
	if slack := eagerWireBudgetBytes - totalWire; slack > eagerWireBudgetBytes/4 {
		t.Logf("the first-paint set is %d B, %d B under its %d B ceiling — "+
			"if that is a real reduction rather than a stripped-down test build, "+
			"lower eagerWireBudgetBytes so the gate keeps its grip:%s",
			totalWire, slack, eagerWireBudgetBytes, table.String())
	}
}

// TestStaticAssets_ChartLibraryIsNotEager is the specific regression Task 20289
// fixed, kept as its own named check.
//
// The byte budget above would eventually catch chart.js returning to the head,
// but only as "something grew by 69 KiB". This says what happened and why it
// matters, which is the difference between a developer reverting their change
// and a developer understanding it.
func TestStaticAssets_ChartLibraryIsNotEager(t *testing.T) {
	set := loadAssets()

	// The library must still be served, content-addressed and compressed —
	// deferring it must not mean dropping it.
	var chartURL string
	for url := range set.byPath {
		if strings.HasPrefix(url, "/assets/chart.") {
			chartURL = url
		}
	}
	if chartURL == "" {
		t.Fatal("no content-addressed chart.js asset is served; the Analytics " +
			"canvases have nothing to draw with")
	}
	if a := set.byPath[chartURL]; a.gz == nil {
		t.Errorf("%s is served uncompressed; the deferred fetch should still "+
			"cross the network gzipped", chartURL)
	}

	// …but nothing on the page may reference it from an attribute a browser
	// acts on before script runs.
	for _, a := range collectEagerAssets(t) {
		if strings.HasPrefix(a.name, "/assets/chart.") {
			t.Errorf("chart.js is back in the first-paint set (%d B wire, %d B "+
				"decoded). It is loaded from the document rather than on demand, "+
				"so every visitor now pays for it again — including the ones who "+
				"never open Analytics, which is most of them.\n"+
				"Load it through ensureChartLib() from the panel that draws, and "+
				"leave the URL in the <meta name=\"cloop-chart-src\"> the loader "+
				"reads.", a.wire, a.decoded)
		}
	}

	// The loader's two halves have to agree on the meta name, and neither side
	// fails loudly if they drift: the page would simply never draw a chart.
	if !strings.Contains(set.page.contents, `name="cloop-chart-src"`) {
		t.Error(`the served page has no <meta name="cloop-chart-src">; ` +
			"ensureChartLib has no URL to fetch and the Analytics tab will " +
			"show its retry banner forever")
	}
	if !strings.Contains(set.bundle, `meta[name="cloop-chart-src"]`) {
		t.Error("nothing in the bundle reads the cloop-chart-src meta tag — " +
			"the deferred loader is gone, so the charts have no way to load")
	}
}
