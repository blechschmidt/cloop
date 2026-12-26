(function() {
'use strict';

// ── Actions (Task 20408) ─────────────────────────────────────────────────────
//
// Markup never carries code. A control names an action — data-action for a
// click, data-action-<event> for any other event — and keeps its arguments in
// data-arg (and data-arg-<name> where it needs more than one), which the
// action reads as data. One listener per event type, on the document, runs
// the action the innermost such element names.
//
// An inline handler is JavaScript the HTML parser assembles from attribute
// text, after it has decoded the character references in it: a project name
// holding the literal text &quot; closed the string it was spliced into and
// ran as code with the viewer's session. Under the policy the hub now sends
// (script-src 'self', no 'unsafe-inline') an inline handler does not run at
// all, so a control converted to an action is also the only kind that works.
//
// ACTIONS is everything a data-action can invoke: a click, Enter in a field,
// a change to one or typing in it — a press the user aims at the control.
// PASSING holds, per event type, what the pointer and a drag set off on their
// way across the page: mouseenter and the drag events run only what was
// registered for that very event (actOn), never an entry of ACTIONS, so an
// element injected over the whole page cannot fire an action as the pointer
// moves. Each entry is called with this = the element and the event as its
// argument; a name a table does not hold throws, so a control nobody
// registered fails loudly rather than as a dead button. Neither is window:
// fetch lives there, and an attribute that could name it would let an
// injected element spend the user's session on a click. (Deferred panels
// route their own data-act through mountPanel, to their own functions only.)
const ACTIONS = Object.create(null);
const PASSING = Object.create(null);
['mouseenter', 'dragstart', 'dragover', 'dragleave', 'drop', 'dragend'].forEach(t => { PASSING[t] = Object.create(null); });

// act registers fn as the action name, its arguments read from the element
// and the event by argsOf (none without it), and leaves fn on window, where
// the rest of the page and the tests have always called it by name. An action
// nothing else calls goes straight into ACTIONS instead. actOn registers one
// for a single PASSING event type; an unknown type throws at boot.
function act(name, fn, argsOf, type) {
  (type ? PASSING[type] : ACTIONS)[name] = function(ev) { return fn.apply(this, argsOf ? argsOf(this, ev) : []); };
  return window[name] = fn;
}
const actOn = (type, name, fn, argsOf) => act(name, fn, argsOf, type);
// The argument readers act is most often given.
const ARG = el => [el.dataset.arg];
const NUM = el => [+el.dataset.arg];
const VAL = el => [el.value];
const EV = (el, ev) => [ev];
const EV_NUM = (el, ev) => [ev, +el.dataset.arg];
// A project by its index in the payload, with the name its card was drawn for.
const IDX_NAME = el => [+el.dataset.arg, el.dataset.argName];
// Two any page may use: a dismiss button that hides the bar it sits in, and a
// read-only field that selects its whole value when clicked, for copying.
ACTIONS.hideParent = function() { this.parentNode.style.display = 'none'; };
ACTIONS.selectText = function() { this.select(); };

function runAction(el, name, ev) {
  // An empty name is a boundary: data-action="" on a container keeps a click
  // inside it from reaching an action further out.
  if (!name) return;
  const h = (PASSING[ev.type] || ACTIONS)[name];
  if (!h) throw new Error('no ' + ev.type + ' action is registered as ' + JSON.stringify(name));
  h.call(el, ev);
}

['click', 'change', 'input', 'keydown', 'dragstart', 'dragover', 'dragleave', 'drop', 'dragend'].forEach(type => {
  const attr = type === 'click' ? 'data-action' : 'data-action-' + type;
  const key = type === 'click' ? 'action' : 'action' + type[0].toUpperCase() + type.slice(1);
  document.addEventListener(type, ev => {
    const t = ev.target;
    if (!t || !t.closest) return;
    // A dialog's backdrop: a click on the element itself, not inside it.
    if (type === 'click' && t.dataset && t.dataset.actionBackdrop) return runAction(t, t.dataset.actionBackdrop, ev);
    const el = t.closest('[' + attr + ']');
    if (el && !el.disabled) {
      // A link to a view (data-route, Task 20534): a plain click opens it
      // here; a click with a modifier is the browser's — a new tab, a window.
      if (type === 'click' && t.closest('a[data-route]')) {
        if (ev.ctrlKey || ev.metaKey || ev.shiftKey) return;
        ev.preventDefault();
      }
      return runAction(el, el.dataset[key], ev);
    }
    if (type !== 'keydown' || ev.isComposing) return;
    // Enter in a field submits what data-action-enter names; Shift+Enter is
    // left to a textarea for a new line.
    const enter = ev.key === 'Enter' && !ev.shiftKey && t.closest('[data-action-enter]');
    if (enter) {
      ev.preventDefault();
      return runAction(enter, enter.dataset.actionEnter, ev);
    }
    // A control drawn as role=button answers Enter and Space as a button would.
    if ((ev.key === 'Enter' || ev.key === ' ') && t.matches('[role="button"][data-action]:not(button)')) {
      ev.preventDefault();
      runAction(t, t.dataset.action, ev);
    }
  });
});
// mouseenter does not bubble, but it is captured on its way to every element
// the pointer enters.
document.addEventListener('mouseenter', ev => {
  const t = ev.target;
  if (t.dataset && t.dataset.actionMouseenter) runAction(t, t.dataset.actionMouseenter, ev);
}, true);

let appState = null;
let evtSource = null;
let activeTab = 'overview';
let showCompletedTasks    = false;
let showCompletedProjects = false;

// ── Filter bar state ─────────────────────────────────────────────────────────
let filterState = { q: '', status: [], tags: [], assignee: '', priority: '' };
const FILTER_TABS = new Set(['tasks','kanban','timeline','deps']);

(function _loadFilterState() {
  try {
    const saved = localStorage.getItem('cloop_filter_state');
    if (saved) filterState = Object.assign({ q:'', status:[], tags:[], assignee:'', priority:'' }, JSON.parse(saved));
  } catch(e) {}
})();

// ── Multi-project mode ───────────────────────────────────────────────────────
let isMultiProject      = false;  // true when multiple projects are registered
// Whether a project list has said so yet. Until one has, the page does not
// know which of the two it is, and shows no project unasked (Task 20508).
let rosterKnown         = false;
let selectedProjectIdx  = null;   // null = no project selected (Projects landing page)
let selectedProjectName = '';
// The selection by path, which survives the list being renumbered — see
// reanchorSelection in 05-projects.js.
let selectedProjectPath = '';

// The tabs that are about the hub, whichever project is open: the ones
// index.html draws with class global-tab. Every other tab shows one project.
const GLOBAL_TABS = ['projects', 'budget', 'executors', 'secrets', 'audit', 'quotas', 'telemetry', 'billing', 'settings'];

// noneOpen: no project is in view — a hub that lists several and has none of
// them opened, or a page that has not read the list yet. Nothing per-project
// is offered then (Task 20508). A request made without an index is answered
// for the hub's own project, so with the Project tabs on screen and nothing
// selected the Tasks tab read "No tasks yet", took a task typed into it for
// that project, and Requirements read its spec file — a project the viewer
// never chose, and under single sign-on possibly one they may not see. A hub
// with one project has it in view once its list has said so.
const noneOpen = () => selectedProjectIdx === null && (isMultiProject || !rosterKnown);

// syncNav shows the per-project navigation (.proj-only in index.html) while a
// project is in view and hides it while none is. Called wherever the answer
// can change: by switchTab, which every open and close of a project runs, and
// by applyProjects, where a project list says how many there are. A page left
// on a project's tab with no project to show goes to the list.
function syncNav() {
  document.body.classList.toggle('in-project', !noneOpen());
  if (isMultiProject && noneOpen() && !GLOBAL_TABS.includes(activeTab)) switchTab('projects');
}

// What to ask the hub before a dropped stream is reopened, to tell a sign-in
// that lapsed (401) from an outage: the open project's state, or with none
// open the project list — never, unasked, the hub's own project's state.
const probeURL = () => noneOpen() ? '/api/projects' : pUrl('/api/state');

// pUrl appends ?project_idx=N to a URL when a project is selected in multi-project mode.
function pUrl(url) {
  if (selectedProjectIdx === null) return url;
  const sep = url.includes('?') ? '&' : '?';
  return url + sep + 'project_idx=' + selectedProjectIdx;
}

// ── Auth token (stored in sessionStorage) ───────────────────────────────────
let authToken = sessionStorage.getItem('cloop_token') || '';

function authHeaders() {
  return authToken ? {'Authorization': 'Bearer ' + authToken} : {};
}

function showLoginModal() {
  // No dismiss: Escape must not close the login gate, because everything
  // behind it is unusable until a token is accepted.
  openOverlay('loginOverlay', {focus: '#loginTokenInput'});
}

function hideLoginModal() {
  closeOverlay('loginOverlay');
  document.getElementById('loginError').classList.remove('visible');
  document.getElementById('loginTokenInput').value = '';
}

act('submitLogin', function() {
  const input = document.getElementById('loginTokenInput');
  const token = input.value.trim();
  if (!token) return;
  // Test the token against the project list, as first paint does: the state
  // endpoint answers with the hub's own project's whole task list.
  fetch('/api/projects', {headers: {'Authorization': 'Bearer ' + token}}).then(r => {
    if (r.status === 401) {
      document.getElementById('loginError').classList.add('visible');
      input.select();
    } else {
      authToken = token;
      sessionStorage.setItem('cloop_token', token);
      hideLoginModal();
      checkAuthAndInit();
    }
  }).catch(() => {
    document.getElementById('loginError').classList.add('visible');
  });
});

// ── Drag-and-drop state ──────────────────────────────────────────────────────
let dragSrcId = null;
let pendingDeleteId = null;

// The run queue exactly as renderTasks last laid it out: the ids of every task
// that can still run, in the order the rows appear. onDrop splices this rather
// than re-deriving an order of its own — the drop target is a position on
// screen, so the only list it can be an index into is the one on screen
// (Task 20299).
let renderedQueue = [];

// ── Live output state ────────────────────────────────────────────────────────
let liveLogText = '';         // accumulated text for the panel
let liveLogAutoScroll = true; // whether to auto-scroll (user can disable by scrolling up)

// setTasksRunBarVisible shows or hides the Tasks tab's Start/Stop bar
// (Task 20253). The bar acts on whichever project is selected, so it must be
// hidden whenever that is nobody: with no selection apiRun() would fall back to
// the hub's own working directory and start a run on a project the user is not
// even looking at.
function setTasksRunBarVisible(visible) {
  const bar = document.getElementById('tasksRunBar');
  if (bar) bar.style.display = visible ? '' : 'none';
}

// clearProjectScopedPanels blanks every panel rendered from appState, for use
// when the selection changes and the new project's first frame has not arrived.
//
// Setting appState = null is not enough by itself: the panels keep the markup
// they were last rendered with, so without this the previous project's task
// rows, kanban cards and live log stay on screen — indistinguishable, to the
// user, from the new project genuinely having those tasks (Task 20197).
//
// The placeholder says "Loading" rather than reusing the "No tasks yet" empty
// state, which would be a false claim about a project we have not read yet.
function clearProjectScopedPanels() {
  const loading = '<div class="empty-state"><h3>Loading…</h3></div>';

  const taskList = document.getElementById('taskListFull');
  if (taskList) taskList.innerHTML = loading;
  panelIf('schedules', 'reset');
  const badge = document.getElementById('taskCountBadge');
  if (badge) badge.textContent = '';

  // Column by column: the Kanban panel fills the columns by id, so a board
  // replaced wholesale stayed "Loading…" until the page was reloaded — after
  // every project switch (Task 20407).
  ['pending', 'in_progress', 'done', 'failed'].forEach(col => {
    const body = document.getElementById('kb-body-' + col);
    if (body) body.innerHTML = '<div style="font-size:11px;color:var(--muted);padding:8px 0;text-align:center">Loading…</div>';
    const cnt = document.getElementById('kb-cnt-' + col);
    if (cnt) cnt.textContent = '';
  });

  const steps = document.getElementById('stepList');
  if (steps) steps.innerHTML = loading;

  // The live log is per-project too, and its buffer is client-side: a stale
  // buffer would keep scrolling the old project's output under the new one
  // until a replay overwrote it.
  liveLogText = '';
  try { renderLiveLog(); } catch(_) {}

  // Nothing is known to be running on a project we have not loaded.
  try { updateBrowserTitle(); } catch(_) {}

  // Likewise for the run bar: until the new project's first frame arrives we
  // cannot say whether it is running, and offering the wrong half of the pair
  // is worse than offering neither. render() puts it back.
  setTasksRunBarVisible(false);

  // AI suggestions are one project's proposals (Task 20342).
  try { resetSuggestPanel(); } catch(_) {}

  // So is a firewall rule set, and its form must never be saved against the
  // next project (Task 20363); loadProjectFirewall shows it again.
  const fw = document.getElementById('projectFirewallPanel');
  if (fw) fw.style.display = 'none';
}

// ── Deferred chart library (Task 20289) ─────────────────────────────────────

// The single in-flight or settled load of chart.js. Memoised so that several
// panels asking at once share one script element, and so returning to a chart
// tab does not refetch.
let _chartLibPromise = null;

// ensureChartLib resolves once window.Chart is usable, fetching the library on
// first demand instead of from the document head.
//
// The URL is read from the <meta> index.html renders rather than written here,
// because it carries the asset's content hash: it changes whenever the library
// does and is served `immutable`. A path hard-coded in JS would either pin a
// stale revision forever or have to give up that caching.
//
// A failed load clears the memo, so the caller's retry is a real second attempt
// rather than the first attempt's rejection replayed for the life of the page.
// That matters because the hub is often reached over a slow or flaky link, and
// a chart that silently never appears is worse than one that says so.
function ensureChartLib() {
  if (window.Chart) return Promise.resolve(window.Chart);
  if (_chartLibPromise) return _chartLibPromise;

  const p = new Promise((resolve, reject) => {
    const meta = document.querySelector && document.querySelector('meta[name="cloop-chart-src"]');
    const src  = meta && meta.getAttribute && meta.getAttribute('content');
    if (!src) {
      reject(new Error('the chart library URL is missing from the page'));
      return;
    }
    if (!document.head || !document.createElement) {
      reject(new Error('no document head to load the chart library into'));
      return;
    }
    const el = document.createElement('script');
    el.src   = src;
    el.async = true;
    el.onload = () => {
      // A 200 that is not the library — a captive portal or an error page
      // served as JS — loads without error but defines no global. Treat that
      // as the failure it is rather than letting `new Chart` throw later.
      if (window.Chart) resolve(window.Chart);
      else reject(new Error('the chart library loaded but defined no Chart global'));
    };
    el.onerror = () => reject(new Error('the chart library could not be fetched'));
    document.head.appendChild(el);
  });

  _chartLibPromise = p;
  // Attaching the handler to p (not to a reassigned variable) also marks p as
  // handled, so a rejection the caller catches does not also surface as an
  // unhandled promise rejection in the console.
  p.catch(() => { if (_chartLibPromise === p) _chartLibPromise = null; });
  return p;
}
window.ensureChartLib = ensureChartLib;

// ── Tab switching ───────────────────────────────────────────────────────────

act('switchTab', function(name) {
  // A tab that shows one project has nothing to show while none is open: a
  // link (/?tab=tasks), a key (2, n) or a resumed view that names one is left
  // where it is (Task 20508).
  if (noneOpen() && !GLOBAL_TABS.includes(name)) return;
  activeTab = name;
  syncNav();
  // Name the screen for the diagnostic trail (Task 20251). Done here rather
  // than left to the reporter's DOM query, because this is the authoritative
  // moment the view changes — and a trail whose view column is one tab behind
  // attributes every error to the panel the user just left.
  try { if (window.cloopTelemetry) window.cloopTelemetry.setView(name); } catch (_) {}
  document.querySelectorAll('.tab-panel').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.m-tab-btn').forEach(el => el.classList.remove('active'));
  const panel  = document.getElementById('tab-'   + name);
  const btn    = document.getElementById('tbtn-'  + name);
  const mBtn   = document.getElementById('mtbtn-' + name);
  if (panel) panel.classList.add('active');
  if (btn)   btn.classList.add('active');
  if (mBtn)  mBtn.classList.add('active');

  // Show/hide unified filter bar.
  _syncFilterBarVisibility(name);

  // Close mobile nav when a tab is selected.
  closeMobileNav();

  // Show/hide FAB: only on tasks tab.
  const fab = document.getElementById('fab-add-task');
  if (fab) fab.style.display = (name === 'tasks') ? 'flex' : 'none';

  // Every tab but Overview, Tasks and Projects fetches its markup and code on
  // first open (Tasks 20386, 20456), and every open runs the panel's own
  // loader — open() — which reads its data afresh, as the bundled loaders
  // here used to. The Executors tab's dialogs and forwarders are execadmin's,
  // fetched beside it rather than after it.
  if (DEFERRED_TABS.includes(name)) openDeferredTab(name);
  if (name === 'executors') deferredPanel('execadmin');

  // Task 20134: no /api/state refetch — appState is hydrated by the WS
  // task_update on initial subscribe (openProject -> connectWS) and kept
  // fresh by state_diff events. Re-render the affected panel directly from
  // the cached state.
  if (name === 'tasks' && appState) renderTasks(appState);
  if (name === 'tasks') panelIf('schedules', 'shown');
  // The Overview's Executor card needs the fleet payload; it is the only
  // per-project field on that page the state diff does not carry, because
  // bindings live in the control plane's database rather than in project
  // state.
  if (name === 'overview') loadExecutors();
  // Live Output could not follow its end while it was out of sight.
  if (name === 'overview') { renderLiveLog(); loadProjectRepositories(); loadProjectMembers(); }
  if (name === 'projects') loadProjects();

  // In multi-project mode, show/hide breadcrumb and project selector: the
  // breadcrumb on the open project's own tabs, never on a global one. By the
  // tab on screen now, not by name: a loader above may have switched tabs
  // itself, and this is still the outer call when it returns. A link used to
  // open its project from inside the Projects tab's load, and the outer call
  // put "Global" over the project it had just opened.
  if (isMultiProject) {
    const bc = document.getElementById('projectBreadcrumb');
    updateProjectSelector();
    if (bc) bc.style.display = GLOBAL_TABS.includes(activeTab) ? 'none' : 'flex';
  }

  // Update scope hint badge in header to make project-vs-global clear.
  updateScopeHint(activeTab);
  syncURL();
}, ARG);

// ── Addresses (Task 20534) ───────────────────────────────────────────────────
//
// The address bar names the view on screen, so a reload, a bookmark or a link
// sent to someone opens it again, and Back and Forward step between views:
//
//   ?project=<path>  the open project, by path: indices shift
//   &tab=<name>      left out for a project's Overview, and with none open for
//                    the landing tab (Projects; a lone project's Overview)
//   &task=<id>       the task whose details are open
//
// Boot opens what the address it was loaded with names (route, called by
// resumeView) and only then starts writing it: until then the page shows
// defaults, not a view anybody chose.
let routed = false;
// The task whose details are open; the one whose opening pushed the entry on
// screen; whether this turn has pushed an entry already; whether the next Back
// is closeTaskDetails' own.
let routeTask = 0, taskEntry = 0, pushed = false, selfBack = false;

// The tab an address that names none opens: a project's Overview, or with
// none open the landing tab.
const homeTab = () => selectedProjectPath || !isMultiProject ? 'overview' : 'projects';

// The address's part naming a project. The path's slashes are left as they
// are, which a query may hold, so the address stays readable.
const projectParam = path => 'project=' + encodeURIComponent(path).replace(/%2F/g, '/');

function routeURL() {
  const q = [];
  if (selectedProjectPath) q.push(projectParam(selectedProjectPath));
  if (activeTab !== homeTab()) q.push('tab=' + activeTab);
  if (routeTask) q.push('task=' + routeTask);
  return location.pathname + (q.length ? '?' + q.join('&') : '');
}

// syncURL writes the view into the address: a new entry, or with replace one
// in place of the entry on screen, for a change nobody navigated to. A press
// that opens a project, then its Tasks, then a task is one entry, not three.
function syncURL(replace) {
  const u = routeURL(), was = location.pathname + location.search;
  if (!routed || u === was) return;
  replace = replace || pushed;
  // An entry that only opened a task's details: closing them goes back.
  taskEntry = !replace && u.replace(/[?&]task=\d+$/, '') === was ? routeTask : 0;
  history[replace ? 'replaceState' : 'pushState'](null, '', u);
  if (!replace) Promise.resolve(pushed = true).then(() => { pushed = false; });
}

// quietly makes a change of view nobody asked for — a list that no longer
// holds the open project, Back, Forward — without adding to the history, then
// sets the address to what is on screen.
function quietly(fn) {
  const was = routed;
  routed = false;
  try { fn(); } finally { routed = was; }
  syncURL(true);
}

// route opens what the address names: at boot, and on Back and Forward, where
// (all) the address is the whole view and what it leaves out goes back to its
// default. At boot what it leaves out is left as it is: on a hub with one
// project the page is usable while its state loads, and a tab pressed then
// must stay. A project the list does not hold is said so, and none of its
// views is opened: on a hub with one project, its tab and task would be that
// project's. What cannot be shown is left out of the address written after. A
// hub with one project has it in view whether or not the address names it.
function route(projects, all) {
  const q = new URLSearchParams(location.search), path = q.get('project');
  let tab = q.get('tab'), task = parseInt(q.get('task'));
  if (!document.getElementById('tab-' + tab)) tab = '';
  const i = path ? projects.findIndex(p => p.path === path) : -1;
  if (path && i < 0) {
    toast('That project is not in your list', 'err');
    if (!GLOBAL_TABS.includes(tab)) tab = task = '';
  }
  if (i >= 0) { if (isMultiProject && i !== selectedProjectIdx) openProject(i, projects[i].name, tab); }
  else if (all && selectedProjectIdx !== null) clearProjectSelection();
  if (tab || all) {
    tab = tab || homeTab();
    if (tab !== activeTab) switchTab(tab);
  }
  if (task > 0 && !noneOpen()) { if (task !== routeTask) openTaskDetails(task); }
  else if (all && routeTask) closeTaskDetails();
}

// Back and Forward. A dialog belongs to the view it was opened over: left
// open, one could write to the project Back has just left. The Back that
// closing a task's details makes lands a moment later, perhaps after another
// press: the address is then set to what is on screen.
addEventListener('popstate', () => selfBack ? (selfBack = false, syncURL(true)) : routed && quietly(() => {
  OVERLAY_STACK.slice().reverse().forEach(o => o.dismiss && o.dismiss());
  route(projList(), 1);
}));

// updateScopeHint reflects whether the active tab is per-project or global.
// In single-project mode the hint still appears so the distinction is clear.
function updateScopeHint(name) {
  const hint = document.getElementById('scopeHint');
  if (!hint) return;
  hint.classList.remove('visible','project','global');
  if (GLOBAL_TABS.includes(name)) {
    hint.textContent = 'Global';
    hint.classList.add('visible','global');
    hint.title = 'This tab applies across all projects (global configuration).';
  } else {
    // A project's tab is only ever on screen with its project (Task 20508).
    hint.textContent = 'Project';
    hint.classList.add('visible','project');
    const projHint = (isMultiProject && selectedProjectName) ? selectedProjectName : 'this project';
    hint.title = 'This tab shows data for ' + projHint + '.';
  }
}

// ── Helpers ─────────────────────────────────────────────────────────────────

// estimateCost returns estimated USD cost or null if the model is unknown.
// Returns 0 for local (ollama) providers. Prices are per 1M tokens.
// ── Provider → Model mapping for dropdowns ──
// The Claude lineup both Claude providers offer: provider.ClaudeModels
// (pkg/provider/claudemodels.go) in the same order, which a pkg/ui test
// checks. Each label is its ID spelled out: fable-5-2 is "Claude Fable 5.2".
const claudeModels = 'fable-5-2 fable-5-1 fable-5 opus-5-6 opus-5-5 opus-5 opus-4-8 opus-4-7 opus-4-6 opus-4-5 sonnet-5-5 sonnet-5 sonnet-4-6 sonnet-4-5 haiku-5-5 haiku-4-5'
  .split(' ').map(id => ({value: 'claude-' + id, label: 'Claude ' + id[0].toUpperCase() + id.slice(1).replace('-', ' ').split('-').join('.')}));
const providerModels = {
  claudecode: [{value: '', label: '(default — claude-sonnet-4-6)'}, ...claudeModels],
  // GitHub Copilot (Task 20447). Its catalog depends on the plan — `copilot`,
  // then /model, lists what yours offers — so these are a start, and a model
  // saved on the project that is not among them is kept (populatePMModelDropdown).
  copilot: [
    {value: '', label: '(default — the CLI’s choice)'},
    {value: 'auto', label: 'Auto (Copilot picks)'},
    {value: 'claude-sonnet-4.5', label: 'Claude Sonnet 4.5'},
    {value: 'claude-opus-4.5', label: 'Claude Opus 4.5'},
    {value: 'claude-haiku-4.5', label: 'Claude Haiku 4.5'},
    {value: 'gpt-5.4', label: 'GPT-5.4'},
    {value: 'gpt-5-mini', label: 'GPT-5 mini'},
  ],
  anthropic: [{value: '', label: '(default — claude-opus-4-6)'}, ...claudeModels],
  // OpenRouter (Task 20551): its catalog is searched in the picker
  // deferred/openrouter.js puts in place of the select.
  openrouter: [{value: '', label: '(default — the configured model)'}],
  openai: [
    {value: '', label: '(default — gpt-4o)'},
    {value: 'gpt-4o', label: 'GPT-4o'},
    {value: 'gpt-4o-mini', label: 'GPT-4o Mini'},
    {value: 'gpt-4-turbo', label: 'GPT-4 Turbo'},
    {value: 'o1', label: 'o1'},
    {value: 'o1-mini', label: 'o1-mini'},
    {value: 'o3-mini', label: 'o3-mini'},
  ],
  ollama: [
    {value: '', label: '(default — llama3.2)'},
    {value: 'llama3.2', label: 'Llama 3.2'},
    {value: 'llama3.1', label: 'Llama 3.1'},
    {value: 'llama3', label: 'Llama 3'},
    {value: 'mistral', label: 'Mistral'},
    {value: 'mixtral', label: 'Mixtral'},
    {value: 'phi3', label: 'Phi-3'},
    {value: 'qwen', label: 'Qwen'},
    {value: 'deepseek', label: 'DeepSeek'},
  ],
};
function updateModelDropdown() {
  const sel = document.getElementById('initModel');
  const prov = document.getElementById('initProvider').value;
  const models = providerModels[prov] || [{value:'', label:'(default)'}];
  sel.innerHTML = models.map(m => '<option value="'+m.value+'">'+m.label+'</option>').join('');
  orPick('initModel', prov, '');
}
// orPick puts OpenRouter's searchable model picker in place of a model select
// while its provider is openrouter, and takes it away after (Task 20551). The
// select keeps the value, so what saves a model reads it as before; new is the
// New project dialog, whose catalog is the hub's rather than a project's.
function orPick(id, prov, pre, isNew) {
  prov === 'openrouter' ? panelAct('openrouter', 'pick', id, pre, isNew) : panelIf('openrouter', 'unpick', id);
}
// orPrices are OpenRouter's prices per million tokens by slug, from the
// catalog the picker loaded: [prompt, completion].
let orPrices = {};
// The init form's provider select names it (data-action-change).
act('updateModelDropdown', updateModelDropdown);

// Track current project's provider+model+effort for pre-populating the
// Provider/Model picker modal opened from the Provider stat card.
let _currentProvider = '';
let _currentModel = '';
let _currentEffort = '';

function prepopulateAdvancedRunOptions(s) {
  _currentProvider = s.provider || '';
  _currentModel    = s.model    || '';
  _currentEffort   = s.effort   || '';
}

// Render the "Active Options" badge grid showing which CLI flags are persistently
// enabled for the current project (from state). Each badge has a unicode icon, a
// human label, and the corresponding CLI flag name. Disabled options are shown
// muted so the user can see which features are available but inactive.
function renderActiveOptions(s) {
  // The Tasks tab's run bar names Evolve Mode too (Task 20358). It decides
  // whether a run stops when the plan drains or keeps adding tasks, which is
  // what someone about to press Start there needs to know. Set here rather
  // than in render() so the optimistic toggle below moves both copies at once.
  const evo = document.getElementById('tasksRunEvolve');
  if (evo) evo.style.display = s.auto_evolve ? '' : 'none';

  const grid = document.getElementById('activeOptionsGrid');
  if (!grid) return;
  // Each entry: [enabled, icon, label, flag, tooltip, toggleKey]
  // toggleKey (optional) makes the badge clickable and POSTs to /api/options/toggle.
  // commit_policy is "done means committed" (Task 20370).
  const cp = s.commit_policy || {};
  // requirements_gate is requirement-gated completion (Task 20461): its badge
  // cycles off → linked → linked+must.
  const rg = s.requirements_gate || {}, rgm = /^linked(\+must)?$/.test(rg.mode) ? rg.mode : 'off';
  const opts = [
    [!!s.auto_evolve,   '🧬', 'Evolve Mode',   '--auto-evolve',  'Click to toggle. Automatically discovers and adds new tasks after the plan completes', 'auto_evolve'],
    [!!s.innovate_mode, '✨', 'Innovate Mode', '--innovate',     'Click to toggle. Creative/experimental feature exploration in evolve prompts', 'innovate_mode'],
    [!!s.skip_clarify,  '⏭️', 'Skip Clarify',  '--skip-clarify', 'Click to toggle. Bypass the interactive goal-clarification Q&A before plan decomposition (applies on next run)', 'skip_clarify'],
    [!!s.parallel,      '⚡', 'Parallel',      '--parallel',     'Click to toggle. Run dependency-ready tasks concurrently (applies on next run)', 'parallel'],
    [!!s.plan_only,     '📝', 'Plan Only',     '--plan-only',    'Click to toggle. Decompose goal into tasks but do not execute', 'plan_only'],
    [!!s.retry_failed,  '🔁', 'Retry Failed',  '--retry-failed', 'Click to toggle. Reset previously-failed tasks to pending before the next run', 'retry_failed'],
    [!!s.dry_run,       '🧪', 'Dry Run',       '--dry-run',      'Click to toggle. Show prompts without invoking the provider (no API calls, no side effects)', 'dry_run'],
    [!!cp.enabled, '📌', 'Done = Committed', '--require-committed', 'Click to toggle. A task is done only once the changes it made are committed; otherwise its turn is handed back', 'require_committed'],
    [!!(cp.enabled && cp.pushed), '🚀', '…and Pushed', '--require-committed=pushed', 'Click to toggle. Also require its commits on the branch upstream', 'require_pushed'],
    [!!s.follow_builds, '🔄', 'Follow New Builds', '--follow-builds', 'Click to toggle. A run on this host adopts a newly deployed cloop build at its next task boundary. Device and container runs keep their own upgrade paths', 'follow_builds'],
    [!!s.expose_thinking, '💭', 'Expose Thinking', '--expose-thinking', 'Click to toggle. Show live what the agent thinks and does: in Live Output, on its task, to everyone who can see this project', 'expose_thinking'],
    [rgm !== 'off', '🧾', 'Requirements: ' + rgm, '--requirements-gate', 'Click to cycle off, linked, linked+must. A task is done only once its requirements pass', {off: 'linked', linked: 'linked+must'}[rgm] || 'off', 1],
    [rgm !== 'off' && !!rg.assess, '🤖', 'Assess Untested', 'gate --assess', 'Click to toggle. The model assesses linked requirements that have no tests', 'assess', 1],
  ];
  const mp = parseInt(s.max_parallel, 10);
  const mpVal = (Number.isFinite(mp) && mp >= 1 && mp <= 64) ? mp : 1;
  const mpDisplay = String(mpVal);
  const parallelControls =
    '<div class="option-badge ' + (s.parallel ? 'on' : 'off') + ' option-config" ' +
      'title="Worker pool cap when Parallel mode is on. Must be between 1 and 64.">' +
      '<span class="opt-icon">🧵</span>' +
      '<span>Max Parallel</span>' +
      '<input type="number" id="maxParallelInput" min="1" max="64" step="1" value="' + mpVal + '" ' +
        'style="width:56px;background:transparent;color:var(--text);border:1px solid var(--border);' +
        'border-radius:4px;padding:2px 4px;font-family:inherit;font-size:inherit;text-align:right;" ' +
        'data-action-change="setMaxParallel" />' +
      '<span class="opt-flag" title="Currently: ' + mpDisplay + ' worker(s)">-j ' + mpDisplay + '</span>' +
    '</div>';
  // Step timeout control. Disabled by default (Task 20147): an unset/empty
  // value means "no timeout", so it renders as "off" rather than implying a
  // 10m default that was never actually applied.
  const stRaw = s.step_timeout;
  const stVal = (stRaw === undefined || stRaw === null || stRaw === '') ? '0' : stRaw;
  const stepTimeoutControl =
    '<div class="option-badge option-config" ' +
      'title="Max duration per task step. Set to 0 (or off) to disable. Disabled by default.">' +
      '<span class="opt-icon">⏱</span>' +
      '<span>Step Timeout</span>' +
      '<input type="text" id="stepTimeoutInput" value="' + (stVal === '0' ? 'off' : stVal) + '" ' +
        'style="width:56px;background:transparent;color:var(--text);border:1px solid var(--border);' +
        'border-radius:4px;padding:2px 4px;font-family:inherit;font-size:inherit;text-align:right;" ' +
        'data-action-change="setStepTimeout" />' +
    '</div>';
  // Per-task default wall-clock budget (Task 20143). 0 = "no timeout"
  // (Task 20148: tasks have no timeout by default). Changes here take effect
  // on all currently-running tasks within a few seconds via the orchestrator's
  // live-deadline poller, not just future tasks.
  const ttRaw = parseInt(s.default_max_minutes, 10);
  const ttVal = (Number.isFinite(ttRaw) && ttRaw > 0) ? ttRaw : 0;
  const ttDisplay = ttVal === 0 ? 'off' : (String(ttVal) + 'm');
  const taskTimeoutControl =
    '<div class="option-badge option-config" ' +
      'title="Default wall-clock budget per task (minutes). 0 means no timeout — tasks run until they finish. Applies immediately to running tasks.">' +
      '<span class="opt-icon">⏲</span>' +
      '<span>Task Timeout</span>' +
      '<input type="number" id="taskTimeoutInput" min="0" max="10080" step="1" value="' + ttVal + '" ' +
        'style="width:64px;background:transparent;color:var(--text);border:1px solid var(--border);' +
        'border-radius:4px;padding:2px 4px;font-family:inherit;font-size:inherit;text-align:right;" ' +
        'data-action-change="setTaskTimeout" />' +
      '<span class="opt-flag" title="0 = no timeout">' + ttDisplay + '</span>' +
    '</div>';
  const enabledCount = opts.filter(o => o[0]).length;
  if (enabledCount === 0) {
    grid.innerHTML =
      '<div class="options-empty">No persistent CLI options are currently enabled. ' +
      'Run with <code>--auto-evolve</code> or <code>--innovate</code> to activate.</div>' +
      buildOptionBadges(opts) + parallelControls + stepTimeoutControl + taskTimeoutControl;
    return;
  }
  grid.innerHTML = buildOptionBadges(opts) + parallelControls + stepTimeoutControl + taskTimeoutControl;
}

// The Active Options inputs name these three as data-action-change.
act('setMaxParallel', function(raw) {
  const n = parseInt(raw, 10);
  if (!Number.isFinite(n) || n < 1 || n > 64) {
    toast('Max Parallel must be between 1 and 64', 'error');
    return;
  }
  // Optimistic update so the badge label flips instantly; revert on failure.
  const prev = appState ? appState.max_parallel : 0;
  if (appState) {
    appState.max_parallel = n;
    try { renderActiveOptions(appState); } catch(_) {}
  }
  apiMethod('POST', pUrl('/api/options/max-parallel'), {value: n}).then(d => {
    if (d && d.ok) {
      toast('Max Parallel set to ' + n, 'success');
    } else {
      if (appState) {
        appState.max_parallel = prev;
        try { renderActiveOptions(appState); } catch(_) {}
      }
      toast('Update failed: ' + (d && d.error ? d.error : 'unknown error'), 'error');
    }
  }).catch(err => {
    if (appState) {
      appState.max_parallel = prev;
      try { renderActiveOptions(appState); } catch(_) {}
    }
    toast('Update failed: ' + err.message, 'error');
  });
}, VAL);

// setTaskTimeout updates the project-level default wall-clock budget per
// task (Task 20143). Submitting 0 means no timeout (Task 20148) — tasks run
// until they finish. Affects currently-running tasks within ~3 seconds via
// the orchestrator's live-deadline poller.
act('setTaskTimeout', function(raw) {
  const n = parseInt(raw, 10);
  if (!Number.isFinite(n) || n < 0 || n > 10080) {
    toast('Task Timeout must be 0 (off) or 1..10080 minutes', 'error');
    return;
  }
  const prev = appState ? appState.default_max_minutes : 0;
  if (appState) {
    appState.default_max_minutes = n;
    try { renderActiveOptions(appState); } catch(_) {}
  }
  apiMethod('POST', pUrl('/api/options/task-timeout'), {value: n}).then(d => {
    if (d && d.ok) {
      toast('Task Timeout set to ' + (n === 0 ? 'off (no timeout)' : n + 'm'), 'success');
    } else {
      if (appState) {
        appState.default_max_minutes = prev;
        try { renderActiveOptions(appState); } catch(_) {}
      }
      toast('Update failed: ' + (d && d.error ? d.error : 'unknown error'), 'error');
    }
  }).catch(err => {
    if (appState) {
      appState.default_max_minutes = prev;
      try { renderActiveOptions(appState); } catch(_) {}
    }
    toast('Update failed: ' + err.message, 'error');
  });
}, VAL);

act('setStepTimeout', function(raw) {
  const val = raw.trim().toLowerCase();
  const sendVal = (val === 'off' || val === '0' || val === '') ? '0' : val;
  apiMethod('POST', pUrl('/api/options/step-timeout'), {value: sendVal}).then(d => {
    if (d && d.ok) {
      toast('Step timeout set to ' + (sendVal === '0' ? 'disabled' : sendVal), 'success');
      if (appState) { appState.step_timeout = sendVal; }
    } else {
      toast('Update failed: ' + (d && d.error ? d.error : 'unknown error'), 'error');
    }
  }).catch(err => toast('Error: ' + err, 'error'));
}, VAL);

function buildOptionBadges(opts) {
  return opts.map(o => {
    const cls = o[0] ? 'on' : 'off';
    const toggleKey = o[5];
    if (toggleKey) {
      return '<button class="option-badge ' + cls + ' togglable" type="button" ' +
        'title="' + esc(o[4]) + '" ' +
        (o[6] ? 'data-action="setReqGate"' : 'data-action="toggleOption"') + ' data-arg="' + toggleKey + '" data-arg-on="' + !o[0] + '">' +
        '<span class="opt-icon">' + o[1] + '</span>' +
        '<span>' + esc(o[2]) + '</span>' +
        '<span class="opt-flag">' + esc(o[3]) + '</span>' +
      '</button>';
    }
    return '<span class="option-badge ' + cls + '" title="' + esc(o[4]) + '">' +
      '<span class="opt-icon">' + o[1] + '</span>' +
      '<span>' + esc(o[2]) + '</span>' +
      '<span class="opt-flag">' + esc(o[3]) + '</span>' +
    '</span>';
  }).join('');
}

// Each Active Options badge names this action, its flag in data-arg and the
// value a click sets in data-arg-on.
//
// The badge is flipped optimistically in the DOM before the POST so the click
// feels instant — without this, the user waits for one HTTP round-trip plus a
// full render(s) (which re-fetches /api/steps) before seeing any visual
// change. On HTTP error the optimistic update is reverted.
act('toggleOption', function(flag, value) {
  const prev = appState ? !!appState[flag] : !value;
  if (appState) {
    appState[flag] = value;
    try { renderActiveOptions(appState); } catch(_) {}
  }
  apiMethod('POST', pUrl('/api/options/toggle'), {flag: flag, value: value}).then(d => {
    if (d && d.ok) {
      const labels = {auto_evolve: 'Evolve Mode', innovate_mode: 'Innovate Mode', skip_clarify: 'Skip Clarify', parallel: 'Parallel Mode', plan_only: 'Plan Only', retry_failed: 'Retry Failed', dry_run: 'Dry Run', require_committed: 'Done = Committed', require_pushed: 'Done = Pushed', follow_builds: 'Follow New Builds', expose_thinking: 'Expose Thinking'};
      toast((labels[flag] || flag) + (value ? ' enabled' : ' disabled'), 'success');
      if (d.commit_policy && appState) { appState.commit_policy = d.commit_policy; renderActiveOptions(appState); }
      // No explicit /api/state refetch — the backend's task_update WebSocket
      // broadcast (or the next render trigger) carries authoritative state.
    } else {
      if (appState) {
        appState[flag] = prev;
        try { renderActiveOptions(appState); } catch(_) {}
      }
      toast('Toggle failed: ' + (d && d.error ? d.error : 'unknown error'), 'error');
    }
  }).catch(err => {
    if (appState) {
      appState[flag] = prev;
      try { renderActiveOptions(appState); } catch(_) {}
    }
    toast('Toggle failed: ' + err.message, 'error');
  });
}, el => [el.dataset.arg, el.dataset.argOn === 'true']);

// The requirements gate's badges (Task 20461): data-arg is the mode a click
// sets, or "assess" to toggle the model's assessment of untested ones.
act('setReqGate', function(arg, on) {
  apiMethod('POST', pUrl('/api/options/requirements-gate'), arg === 'assess' ? {assess: on} : {mode: arg}).then(d => {
    if (!d || !d.ok) throw new Error(d && d.error || 'unknown error');
    const g = d.requirements_gate || {};
    if (appState) { appState.requirements_gate = g; renderActiveOptions(appState); }
    toast('Requirements gate: ' + g.mode + (g.assess ? ', assessing untested' : ''), 'success');
  }).catch(err => toast('Update failed: ' + err.message, 'error'));
}, el => [el.dataset.arg, el.dataset.argOn === 'true']);

function estimateCost(provider, model, inputTok, outputTok) {
  const p = (provider || '').toLowerCase();
  if (p === 'ollama') return 0;
  const m = (model || '').toLowerCase();
  // An OpenRouter model is priced from its catalog, once it has loaded.
  if (p === 'openrouter') {
    const o = orPrices[m];
    return o ? (inputTok / 1e6) * o[0] + (outputTok / 1e6) * o[1] : null;
  }
  // Pricing table: [inputPerM, outputPerM] in USD. The Claude rows are
  // pkg/cost's prices, and a pkg/ui test fails when they differ or when a
  // model in claudeModels has no row. (Haiku 5.5 costs five times as much
  // per request over 100k prompt tokens; token totals cannot tell, so this
  // estimate uses its standard price, as pkg/cost's Estimate does.)
  const prices = {
    'claude-fable-5-2': [8, 40],
    'claude-fable-5-1': [10, 50],
    'claude-fable-5': [10, 50],
    'claude-opus-5-6': [4, 20],
    'claude-opus-5-5': [4, 20],
    'claude-opus-5': [5, 25],
    'claude-opus-4-8': [5, 25],
    'claude-opus-4-7': [5, 25],
    'claude-opus-4-6': [5, 25],
    'claude-opus-4-5': [5, 25],
    'claude-sonnet-5-5': [2, 10],
    'claude-sonnet-5': [2, 10],
    'claude-sonnet-4-6': [3, 15],
    'claude-sonnet-4-5': [3, 15],
    'claude-haiku-5-5': [0.1, 0.5],
    'claude-haiku-4-5': [1, 5],
    'claude-3-opus-20240229': [15, 75],
    'claude-3-5-sonnet-20241022': [3, 15],
    'claude-3-5-haiku-20241022': [0.8, 4],
    'claude-3-haiku-20240307': [0.25, 1.25],
    'gpt-4o': [2.5, 10],
    'gpt-4o-mini': [0.15, 0.6],
    'gpt-4-turbo': [10, 30],
    'gpt-4': [30, 60],
    'gpt-3.5-turbo': [0.5, 1.5],
    'o1': [15, 60],
    'o1-mini': [3, 12],
    'o3-mini': [1.1, 4.4],
    'gemini-1.5-pro': [1.25, 5],
    'gemini-1.5-flash': [0.075, 0.3],
    'llama3': [0, 0],
    'llama3.1': [0, 0],
    'llama3.2': [0, 0],
    'mistral': [0, 0],
    'mixtral': [0, 0],
  };
  // Exact match
  if (prices[m]) {
    const [inM, outM] = prices[m];
    return (inputTok / 1e6) * inM + (outputTok / 1e6) * outM;
  }
  // Prefix match (longest wins)
  let best = null, bestLen = 0;
  for (const key of Object.keys(prices)) {
    if (key.length > bestLen && m.startsWith(key)) {
      best = prices[key]; bestLen = key.length;
    }
  }
  if (best) {
    return (inputTok / 1e6) * best[0] + (outputTok / 1e6) * best[1];
  }
  // claudecode without explicit model: assume sonnet
  if (p === 'claudecode' || p === '') {
    const [inM, outM] = prices['claude-sonnet-4-6'];
    return (inputTok / 1e6) * inM + (outputTok / 1e6) * outM;
  }
  return null;
}

function fmtDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return d.toLocaleDateString(undefined,{month:'short',day:'numeric'})+' '+
         d.toLocaleTimeString(undefined,{hour:'2-digit',minute:'2-digit'});
}

function fmtNum(n) {
  if (!n) return '0';
  if (n >= 1e6) return (n/1e6).toFixed(1)+'M';
  if (n >= 1e3) return (n/1e3).toFixed(1)+'K';
  return String(n);
}

function esc(s) {
  return String(s ?? '')
    .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
    .replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}

// safeURL is u when it may be a link's href — http or https — and '' when not.
// esc() keeps a value inside its attribute; it does nothing about a
// javascript: URL a task's links can carry (Task 20408).
function safeURL(u) {
  return /^https?:\/\//i.test(u || '') ? u : '';
}

// errText: any API error value -> one line of readable text (Task 20320).
// Cases and rationale: claude_login_frontend_test.go. Terse: ships on first paint.
function errText(x) {
  if (x == null) return '';
  if (typeof x === 'string') return x;
  if (typeof x !== 'object') return String(x);
  if (typeof x.message === 'string' && x.message) {
    var need = x.details && x.details.required_permission;
    return need ? x.message + ' (requires ' + need + ')' : x.message;
  }
  // Unwrap once; the identity test stops a self-referential body.
  if (x.error != null && x.error !== x) return errText(x.error);
  if (typeof x.code === 'string' && x.code) return x.code;
  try { var j = JSON.stringify(x); return j === '{}' ? '' : j; } catch (_) { return String(x); }
}

function toast(msg, type) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'show ' + (type || '');
  clearTimeout(el._t);
  el._t = setTimeout(() => { el.className = ''; }, 3000);
}

// ── Permissions (Task 20164) ─────────────────────────────────────────────────
// myPerms/myGlobalPerms mirror what /api/me reports for the selected project
// and for fleet-wide actions. With OIDC disabled the server reports every
// permission, so the same gating code runs unchanged in single-tenant use.
// Until /api/me answers we assume full access: the alternative — starting
// locked down — makes the dashboard flicker every control on first paint.
let myPerms = null;
let myGlobalPerms = null;
let myRole = '';
// Whether the hub has single sign-on: project sharing exists only there.
let myOIDC = false;
// Which face of the Billing tab /api/me offers: "hub", "customer" or none.
let myBilling = '';

function can(perm) {
  return myPerms === null || myPerms.indexOf(perm) !== -1;
}
function canGlobal(perm) {
  return myGlobalPerms === null || myGlobalPerms.indexOf(perm) !== -1;
}

// applyPermissionGating hides or disables every element that declares a
// required permission via data-perm / data-global-perm. Elements marked
// data-perm-hide are removed from the layout entirely; the rest are disabled
// in place with an explanatory title, which is friendlier for controls whose
// absence would make a panel look broken.
function applyPermissionGating(root) {
  const scope = root || document;
  scope.querySelectorAll('[data-perm],[data-global-perm]').forEach(el => {
    const need = el.getAttribute('data-perm');
    const needGlobal = el.getAttribute('data-global-perm');
    const ok = (!need || can(need)) && (!needGlobal || canGlobal(needGlobal));
    if (el.hasAttribute('data-perm-hide')) {
      el.style.display = ok ? '' : 'none';
      return;
    }
    el.disabled = !ok;
    el.classList.toggle('perm-denied', !ok);
    if (!ok) {
      el.title = 'Your role (' + (myRole || 'none') + ') does not permit this action';
    } else if (el.title && el.title.indexOf('does not permit') !== -1) {
      el.title = '';
    }
  });
  moveGate();
}

// refreshPermissions re-reads /api/me for the currently selected project and
// re-applies gating. Called on load and whenever the project changes, since
// a user may hold different roles on different projects.
function refreshPermissions() {
  return fetch(pUrl('/api/me'), {headers: authHeaders()})
    .then(r => {
      // On an SSO hub /api/me needs a session too, so a 401 here is the
      // session having lapsed (Task 20359).
      if (r.status === 401) { handleUnauthorized(r); return null; }
      return r.ok ? r.json() : null;
    })
    .then(me => {
      if (!me) return null;
      myPerms = Array.isArray(me.permissions) ? me.permissions : null;
      myGlobalPerms = Array.isArray(me.global_permissions) ? me.global_permissions : null;
      myRole = me.role || '';
      myOIDC = !!me.oidc_enabled;
      // The Billing tab is /api/me's to offer, not a permission's (Task 20530).
      myBilling = me.billing || '';
      ['tbtn-billing', 'mtbtn-billing'].forEach(id => { const b = document.getElementById(id); if (b) b.style.display = myBilling ? '' : 'none'; });
      if (activeTab === 'billing') panelIf('billing', 'perms');
      applyPermissionGating();
      renderHubDisk(me.hub_disk);
      hubHealthPerms();
      // The Members card's controls depend on the role just read (Task 20366).
      if (activeTab === 'overview') loadProjectMembers();
      panelIf('openrouter', 'perms');
      // The same answer re-arms the silent sign-in renewal (32-renew.js): every
      // reason to re-read permissions is a reason the session's clocks moved.
      noteSessionSchedule(me);
      // The caller's own quota badge rides the same refresh: it changes for
      // exactly the reasons permissions do (a new project selected, an admin
      // edit) and one round trip fewer is one fewer to keep in sync.
      try { window.refreshMyQuota && window.refreshMyQuota(); } catch (_) {}
      return me;
    })
    .catch(() => null);
}

// _duFmtBytes renders a byte count for a reader: the hub-disk banner below, and
// the Budget tab's Disk & Retention panel (deferred/budget.js) through
// panelHelpers().fmtBytes.
function _duFmtBytes(n) {
  if (n === null || n === undefined) return '—';
  const KB = 1024, MB = KB * 1024, GB = MB * 1024;
  if (n < KB) return n + ' B';
  if (n < MB) return (n / KB).toFixed(1) + ' KB';
  if (n < GB) return (n / MB).toFixed(1) + ' MB';
  return (n / GB).toFixed(2) + ' GB';
}

// renderHubDisk shows the admin banner while the hub's state volume is below
// its free-space floor (Task 20381). /api/me carries it to admins only; the
// hub's 'hub_disk' push re-reads it when the volume crosses the floor.
function renderHubDisk(d) {
  const el = document.getElementById('hubDiskBanner');
  if (!el) return;
  el.style.display = d ? '' : 'none';
  if (d) document.getElementById('hubDiskText').textContent = 'Hub disk space low: volume ' + d.volume +
    ' has ' + _duFmtBytes(d.free_bytes) + ' free, below the ' + _duFmtBytes(d.floor_bytes) +
    ' floor. Runs writing there start nothing until there is room again.';
}

// handleForbidden renders a 403/404-from-authorization as an explanation
// rather than letting the caller fail silently or show a raw error. The
// permission set is refreshed afterwards because a 403 means the client's
// view of what it may do is stale — the operator may have just changed it.
//
// retry, when given, replays the refused request. It is used for one class of
// denial only: claims that were merely too old, which the hub marks renewable
// and a silent renewal can clear without the user seeing anything (Task 20359).
// Everything else is a real answer about authority and is reported.
function handleForbidden(r, payload, retry) {
  const err = (payload && payload.error) || {};
  const details = err.details || {};
  if (retry && details.renewable) {
    return renewAndRetry(retry).then(res => res.retried ? res.value : reportForbidden(err, details));
  }
  return reportForbidden(err, details);
}

function reportForbidden(err, details) {
  const need = details.required_permission || '';
  // The server's sentence first: a claim-freshness denial names the config
  // changes that fix the hub, which required_permission alone threw away.
  toast(errText(err) || (need
    ? 'Not permitted: this action needs "' + need + '"'
    : 'Not permitted by your role'), 'error');
  refreshPermissions();
  return Promise.reject(new Error(err.code || 'FORBIDDEN'));
}

// parseAPIResponse centralises the auth/authorization outcomes so every
// caller degrades the same way: 401 sends the user back to whoever
// authenticates them (handleUnauthorized), 403 explains the denial or quietly
// renews and retries, and everything else resolves to the decoded body.
function parseAPIResponse(r, retry) {
  if (r.status === 401) {
    // A privileged action on a session signed in too long ago (Task 20448):
    // the person confirms it is them and the request replays, rather than the
    // tab signing in from scratch.
    if (r.headers.get('X-Cloop-Reauth')) return r.json().catch(() => null).then(b => reauthAsk(b && b.error, retry));
    handleUnauthorized(r); return Promise.reject(new Error('401'));
  }
  if (r.status === 403) {
    return r.json().catch(() => null).then(body => handleForbidden(r, body, retry));
  }
  return r.json().then(normalizeAPIError);
}

// reauthAsk opens the deferred "Confirm it's you" dialog for a refusal, and
// settles with the replayed request — or, when the dialog cannot load, says
// what the hub said.
function reauthAsk(err, retry) {
  return deferredPanel('reauth').then(p => p.ask(err, retry), () => {
    toast(errText(err) || 'Sign in again to continue', 'error');
    throw new Error('REAUTH_REQUIRED');
  });
}

// normalizeAPIError flattens apierror's {"error":{code,message}} into the
// {"error":"text"} every caller already reads, so the hub's two dialects become
// one here rather than at ~100 render sites (Task 20320).
function normalizeAPIError(body) {
  if (body && typeof body === 'object' && body.error != null && typeof body.error !== 'string') {
    // errorDetail keeps code/details, which the flattened string drops and
    // oidcErrField still needs to blame the right input.
    body.errorDetail = body.error;
    body.error = errText(body.error);
  }
  return body;
}

// _again marks the one replay handleForbidden may make, so a second refusal is
// reported rather than renewed again: a hub refusing for a reason a renewal
// cannot fix must not loop against the identity provider.
function api(url, body, _again) {
  const ah = authHeaders();
  const opts = body !== undefined
    ? { method: 'POST', headers: Object.assign({'Content-Type':'application/json'}, ah), body: JSON.stringify(body) }
    : { method: 'GET',  headers: ah };
  return fetch(url, opts).then(r => parseAPIResponse(r, _again ? null : () => api(url, body, true)));
}

function apiMethod(method, url, body, _again) {
  const opts = { method, headers: authHeaders() };
  if (body !== null && body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  return fetch(url, opts).then(r => parseAPIResponse(r, _again ? null : () => apiMethod(method, url, body, true)));
}

// pauseReasonLabels is the operator-facing noun for each pausereason.Code
// (pkg/pausereason). Kept in sync with the Go enum by
// TestEveryPauseReasonCodeIsRenderable in tests/arch — a code with no entry
// here would render its raw identifier to the operator.
const pauseReasonLabels = {
  usage_cap:    'subscription usage cap reached',
  budget:       'budget limit reached',
  token_budget: 'token budget reached',
  step_limit:   'step limit reached',
  approval:     'waiting for approval',
  abort:        'run aborted',
  cancelled:    'run interrupted',
  plan_only:    'plan-only mode',
  idle:         'no runnable tasks',
  operator:     'stopped by operator',
  stale:        'previous run ended unexpectedly',
  state_not_persisted: 'progress not saved',
  uncommitted_work: 'work left uncommitted',
  disk_low: 'disk space low',
  executor_lost: 'executor lost',
  disk_limit: 'workspace over its disk limit',
  starter_unavailable: "starter's Claude account unavailable",
  pool_capacity: 'waiting for pool capacity',
  readers_changed: 'a project it reads stopped listing it',
  work_added: 'work was added while it ran',
  customer_budget: "held by its customer's budget",
  executor_unreachable: 'waiting for its executor',
};

// pauseReasonText renders a pause reason as one line of prose:
//
//   5-hour cap reached, resumes 14:50
//
// The clock is formatted in the browser's zone, which is why the server sends
// resumes_at as an RFC3339 instant and does not format it: only the browser
// knows what time it is where the reader is sitting. A reset that has already
// passed is not shown as a future time — the hub's sweep may not have run yet,
// and "resumes 14:50" at 15:10 reads as broken rather than as pending.
function pauseReasonText(pr) {
  if (!pr || !pr.code) return '';
  const label = pr.detail || pauseReasonLabels[pr.code] || pr.code;
  if (!pr.resumes_at) return label;
  const at = new Date(pr.resumes_at);
  if (isNaN(at.getTime())) return label;
  if (at.getTime() <= Date.now()) return label + ', resuming';
  const hh = String(at.getHours()).padStart(2, '0');
  const mm = String(at.getMinutes()).padStart(2, '0');
  return label + ', resumes ' + hh + ':' + mm;
}

// isActiveRunStatus reports whether a project's stored status says a run is in
// flight. 'evolving' does: an auto-evolve run whose plan has drained is asking
// the provider for its next tasks, and its harness is as alive then as during
// any task. The hub has always counted both (stale recovery, the health rules,
// the quota sweep). The dashboard keyed on 'running' alone, so for the whole of
// every evolve round it offered Start on a live run and the Tasks tab said
// "Not running" (Task 20358).
function isActiveRunStatus(status) {
  return status === 'running' || status === 'evolving';
}

// runWaits: a disk_low pause is held by a live run that resumes by itself once
// there is space again (Task 20381), and executor_unreachable is how the hub
// shows a run whose device is not answering and that waits for it (Task 57). The
// project of either offers Stop, not Start.
function runWaits(s) {
  return !!s && s.status === 'paused' && !!s.pause_reason &&
    (s.pause_reason.code === 'disk_low' || s.pause_reason.code === 'executor_unreachable');
}

// statusParts is statusBadge's class and wording, for a caller that restyles
// an element it already has rather than inserting markup.
function statusParts(status, pauseReason) {
  const s = status || 'unknown';
  const labels = {running:'Running',complete:'Complete',failed:'Failed',
                  paused:'Paused',initialized:'Ready',evolving:'Evolving'};
  let label = labels[s] || s;
  if (s === 'paused') {
    const why = pauseReasonText(pauseReason);
    if (why) label += ': ' + why;
  }
  return {cls: s, label: label};
}

// statusBadge renders the run status. A paused run carries why it paused when
// the caller has it, so the dashboard distinguishes a run waiting on a human
// from one that restarts by itself at 14:50 — before this the two were the
// same word.
function statusBadge(status, pauseReason) {
  const p = statusParts(status, pauseReason);
  return '<span class="badge '+esc(p.cls)+'"><span class="badge-dot"></span>'+esc(p.label)+'</span>';
}

function taskIcon(status) {
  const icons = {pending:'◦',in_progress:'◎',done:'✓',failed:'✗',skipped:'⊘'};
  return icons[status] || '◦';
}

function priorityBadge(p) {
  const cls = p<=1?'p1':p<=3?'p2':'p3';
  return '<span class="task-priority '+cls+'">P'+p+'</span>';
}

