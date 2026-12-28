// layout_sweep_browser.js — every dashboard tab and every dialog, laid out by a
// real browser at phone, tablet and desktop widths, and asked whether anything
// spills, clips or hangs off the screen (Task 20407).
//
// Usage: node layout_sweep_browser.js <chrome> <base-url> <config.json>
// Prints one JSON document on stdout; layout_sweep_browser_test.go owns every
// judgement made from it.
//
// The config names the viewports, the tabs, the elements allowed to scroll
// sideways and the fixture's strings. The dialogs are this file's: OPENERS
// below is the registry the Go side holds against every openOverlay() call
// site, so a dialog added without an opener here fails the gate.
//
// With mode "xss" (Task 20408, xss_browser_test.go) the same tabs and dialogs
// are opened over a hub seeded with hostile strings, and instead of measuring
// each one the driver presses every control in it — buttons, actions, fields
// typed into, selects changed — and reports what the page's policy blocked,
// whether the sentinel those strings set ever got set, and any element that
// carries a handler attribute or a javascript: URL.

'use strict';

const {spawn} = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const CHROME = process.argv[2];
const BASE = process.argv[3];
const CONFIG = JSON.parse(fs.readFileSync(process.argv[4], 'utf8'));
const F = CONFIG.fixture;

const sleep = ms => new Promise(r => setTimeout(r, ms));

// How long Chrome gets to report its DevTools port, in 50 ms polls: 90 s
// (Task 20372).
const CHROME_START_POLLS = 1800;

// How long to keep looking for a condition, never a pause a healthy run sits
// out: under -race a control-plane round trip can take seconds.
const WAIT_MS = 30000;

class CDP {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.handlers = [];
    ws.addEventListener('message', ev => {
      const msg = JSON.parse(ev.data);
      if (msg.id === undefined) {
        for (const h of this.handlers) h(msg);
        return;
      }
      const p = this.pending.get(msg.id);
      if (!p) return;
      this.pending.delete(msg.id);
      msg.error ? p.reject(new Error(msg.error.message)) : p.resolve(msg.result);
    });
  }
  on(fn) { this.handlers.push(fn); }
  send(method, params) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      // Cleared on the reply (Task 20372).
      const timer = setTimeout(() => {
        if (this.pending.delete(id)) reject(new Error(method + ' timed out'));
      }, 20000);
      this.pending.set(id, {
        resolve: v => { clearTimeout(timer); resolve(v); },
        reject: e => { clearTimeout(timer); reject(e); },
      });
      this.ws.send(JSON.stringify({id, method, params: params || {}}));
    });
  }
  async eval(expr) {
    const r = await this.send('Runtime.evaluate', {expression: expr, awaitPromise: true, returnByValue: true});
    if (r.exceptionDetails) {
      throw new Error('eval failed: ' + JSON.stringify(r.exceptionDetails.exception || r.exceptionDetails));
    }
    return r.result.value;
  }
  async key(key, code, vk, modifiers) {
    const base = {key, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers: modifiers || 0};
    await this.send('Input.dispatchKeyEvent', Object.assign({type: 'rawKeyDown'}, base));
    await this.send('Input.dispatchKeyEvent', Object.assign({type: 'keyUp'}, base));
  }
}

async function launchChrome() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloop-layoutsweep-'));
  const proc = spawn(CHROME, ['--headless=new', '--remote-debugging-port=0', '--user-data-dir=' + dir,
    '--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu', 'about:blank'],
  {stdio: ['ignore', 'ignore', 'pipe'], detached: true});
  let stderr = '';
  proc.stderr.on('data', d => { stderr += d.toString(); });
  // A launch that fails after the spawn must take Chrome with it, or node never
  // exits and the Go test hangs to the package timeout (Task 20340).
  try {
    let port = 0;
    for (let i = 0; i < CHROME_START_POLLS && !port; i++) {
      await sleep(50);
      if (proc.exitCode !== null) throw new Error('chrome exited: ' + stderr);
      try {
        const txt = fs.readFileSync(path.join(dir, 'DevToolsActivePort'), 'utf8').split('\n');
        if (txt[0] && txt[0].trim()) port = Number(txt[0].trim());
      } catch (e) { /* not written yet */ }
    }
    if (!port) throw new Error('chrome never reported a debugging port: ' + stderr);
    const list = await (await fetch('http://127.0.0.1:' + port + '/json/list',
      {signal: AbortSignal.timeout(15000)})).json();
    const page = list.find(t => t.type === 'page');
    if (!page) throw new Error('no page target');
    const ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((res, rej) => {
      setTimeout(() => rej(new Error('cdp connect timed out')), 15000).unref();
      ws.addEventListener('open', res, {once: true});
      ws.addEventListener('error', () => rej(new Error('cdp connect failed')), {once: true});
    });
    return {cdp: new CDP(ws), proc, dir};
  } catch (e) {
    try { process.kill(-proc.pid, 'SIGKILL'); } catch (_) { /* already gone */ }
    throw e;
  }
}

// Chrome runs in its own process group (spawned detached), so one signal takes
// its helpers with it; then the profile can go.
async function closeChrome(proc, dir) {
  try { process.kill(-proc.pid, 'SIGKILL'); } catch (_) { /* already gone */ }
  for (let i = 0; i < 100 && proc.exitCode === null && proc.signalCode === null; i++) await sleep(20);
  try { fs.rmSync(dir, {recursive: true, force: true, maxRetries: 5, retryDelay: 100}); } catch (_) { /* best effort */ }
}

// ── The probe ───────────────────────────────────────────────────────────────
//
// internal/layoutsweep/probe.js, installed in every document the page loads:
// its measure() reports what overflows at the width Chrome is emulating, and
// internal/layoutsweep turns that into the findings the Go side fails on. The
// documentation site's demo sweep (scripts/demo/walk.js) injects the same
// file, so the dashboard and its demo are held to one definition of overflow.
const PROBE = fs.readFileSync(path.join(__dirname, '..', '..', '..', 'internal', 'layoutsweep', 'probe.js'), 'utf8');

// ── The XSS crawl (mode "xss") ──────────────────────────────────────────────
//
// Installed in every document beside a recorder of what the policy blocks.
// list() names every control under a scope by a selector path it can be found
// by again; activate() presses one the way its kind is used: a click, a
// select moved to its next option, a field filled with a hostile string and
// submitted with Enter. A link is not followed off the page — inspect()
// reports its scheme instead. window.open is recorded, not opened.
const XSS_PROBE = String.raw`
window.__csp = [];
document.addEventListener('securitypolicyviolation', e => window.__csp.push({
  directive: e.effectiveDirective, blocked: e.blockedURI, sample: e.sample, source: e.sourceFile, line: e.lineNumber,
}));
window.__opened = [];
window.open = function (u) { window.__opened.push(String(u)); return null; };
window.__xssCrawl = (function () {
  'use strict';
  const SEL = 'button, a[href], summary, select, input:not([type="hidden"]), textarea, [role="button"], ' +
    '[role="option"], [role="tab"], [tabindex], [data-action], [data-act], [data-action-change], ' +
    '[data-action-input], [data-action-enter], [data-action-keydown], [data-change], [data-input], [data-enter]';
  function pathOf(el) {
    const parts = [];
    for (let n = el; n && n.nodeType === 1; n = n.parentElement) {
      if (n.id) { parts.unshift('#' + CSS.escape(n.id)); break; }
      let i = 1;
      for (let s = n.previousElementSibling; s; s = s.previousElementSibling) if (s.tagName === n.tagName) i++;
      parts.unshift(n.tagName.toLowerCase() + ':nth-of-type(' + i + ')');
    }
    return parts.join(' > ');
  }
  const shown = el => el.checkVisibility({checkVisibilityCSS: true}) && !el.disabled;
  const label = el => ((el.getAttribute('data-action') || el.getAttribute('data-act') || el.id ||
    el.tagName.toLowerCase()) + ' ' + (el.innerText || el.value || el.getAttribute('aria-label') || '')).slice(0, 60);
  function list(scope) {
    const out = [], seen = new Set();
    for (const s of scope) {
      const root = document.querySelector(s);
      if (!root) continue;
      for (const el of [root, ...root.querySelectorAll(SEL)]) {
        if (!el.matches(SEL) || !shown(el)) continue;
        const p = pathOf(el);
        if (seen.has(p)) continue;
        seen.add(p);
        out.push({path: p, label: label(el)});
      }
    }
    return out;
  }
  function present(p) {
    const el = document.querySelector(p);
    return !!el && shown(el);
  }
  function activate(p, hostile) {
    const el = document.querySelector(p);
    if (!el || !shown(el)) return 'gone';
    const tag = el.tagName;
    if (tag === 'A') {
      const h = (el.getAttribute('href') || '').trim();
      if (h.startsWith('#') || /^javascript:/i.test(h)) { el.click(); return 'ok'; }
      return 'link';
    }
    if (tag === 'SELECT') {
      if (el.options.length > 1) {
        el.selectedIndex = (el.selectedIndex + 1) % el.options.length;
        el.dispatchEvent(new Event('change', {bubbles: true}));
      }
      return 'ok';
    }
    if (tag === 'TEXTAREA' || (tag === 'INPUT' && /^(text|search|email|url|number|password|tel|)$/i.test(el.type))) {
      el.focus();
      if (!el.readOnly) {
        el.value = el.type === 'number' ? '7' : hostile;
        el.dispatchEvent(new Event('input', {bubbles: true}));
        el.dispatchEvent(new Event('change', {bubbles: true}));
      }
      el.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter', bubbles: true, cancelable: true}));
      el.click();
      return 'ok';
    }
    if (tag === 'INPUT' && el.type === 'file') return 'file';
    el.click();
    return 'ok';
  }
  function inspect() {
    const found = [];
    for (const el of document.querySelectorAll('*')) {
      for (const a of el.attributes) {
        if (/^on/i.test(a.name)) found.push({kind: 'handler', where: pathOf(el), detail: a.name + '=' + a.value.slice(0, 80)});
        if (/^(href|src|action|formaction|xlink:href)$/i.test(a.name) && /^\s*javascript:/i.test(a.value)) {
          found.push({kind: 'javascript-url', where: pathOf(el), detail: a.name + '=' + a.value.slice(0, 80)});
        }
      }
      if (el.tagName === 'SCRIPT' && !el.src && el.textContent.trim()) {
        found.push({kind: 'inline-script', where: pathOf(el), detail: el.textContent.slice(0, 80)});
      }
      if ((el.tagName === 'IMG' && el.getAttribute('src') === 'x') || (el.tagName === 'svg' && el.hasAttribute('onload'))) {
        found.push({kind: 'injected-element', where: pathOf(el), detail: el.outerHTML.slice(0, 80)});
      }
    }
    return found;
  }
  // drain hands over what this document recorded, and starts afresh.
  function drain() {
    const out = {csp: window.__csp.splice(0), opened: window.__opened.splice(0),
      xss: window.__xss === undefined ? null : String(window.__xss)};
    return out;
  }
  return {list, present, activate, inspect, drain};
})();
`;

// ── Page helpers ────────────────────────────────────────────────────────────

const q = s => JSON.stringify(s);
const visible = sel => `(() => { const e = document.querySelector(${q(sel)});
  return !!e && e.checkVisibility({checkVisibilityCSS: true}); })()`;
const textOf = sel => `((document.querySelector(${q(sel)}) || {}).innerText || '')`;
const hasText = (sel, s) => `${textOf(sel)}.includes(${q(s)})`;
// hasContent reads textContent, which an SVG's text has and innerText may not.
const hasContent = (sel, s) => `((document.querySelector(${q(sel)}) || {}).textContent || '').includes(${q(s)})`;
// taskDrawn: the open task's result is on screen, and as the Markdown it is
// (Task 20560) rather than as the text it is until the script for that is here.
const taskDrawn = () => `[...document.querySelectorAll('#td-body .md')].some(e => e.textContent.includes(${q(F.resultShown)}))`;

let cdp;
let inflight = new Map();   // requestId -> url, for the requests the page is waiting on
let current = 'boot';       // the scenario running, to attribute what the page throws
const exceptions = [];      // every uncaught exception, by scenario
// Mode "xss" only.
const XSS = CONFIG.mode === 'xss';
let waitMs = WAIT_MS;       // what waitFor and idle allow; within() shortens it
let blocking = false;       // refuse the page's writes (Fetch.requestPaused)
let blocked = 0;            // writes refused
let navigations = 0;        // main-frame navigations, to notice a click that left the page
const cspIssues = [];       // what the browser says its policy blocked, by scenario
// The scripts fetched beyond the page's own four — the deferred panels and
// chart.js — and what the page logged as an error, each by the scenario that
// was running (Task 20456): every tab of DEFERRED_TABS has to arrive with the
// first open of its own tab, and draw with nothing logged.
const scriptsFetched = [];
const consoleErrors = [];
const EAGER_SCRIPTS = new Set(['app', 'errboundary', 'theme']);

function track() {
  cdp.on(msg => {
    const p = msg.params || {};
    switch (msg.method) {
    case 'Network.requestWillBeSent':
      // A server-sent event stream never finishes; it is not a load. Nor is
      // the page's own trail, which nothing on the page waits for: a
      // keepalive fetch, or on unload a beacon that outlives its document and
      // may never report finishing here — one that did not stalled every boot
      // after it (CI run 38985699187). The sweep answers it itself, below.
      if (p.type !== 'EventSource' && !(p.request.method === 'POST' && /\/api\/telemetry(\?|$)/.test(p.request.url))) {
        inflight.set(p.requestId, p.request.url);
      }
      {
        const m = /\/assets\/([a-z-]+)\.[0-9a-f]{16}\.js$/.exec(new URL(p.request.url).pathname);
        if (m && !EAGER_SCRIPTS.has(m[1])) scriptsFetched.push({scenario: current, script: m[1]});
      }
      break;
    case 'Network.loadingFinished':
    case 'Network.loadingFailed':
      inflight.delete(p.requestId);
      break;
    case 'Runtime.consoleAPICalled': {
      // console.error, and the warning panelIf gives a panel function that
      // threw ("cloop: …").
      const line = (p.args || []).map(a => a.value !== undefined ? String(a.value) : (a.description || '')).join(' ');
      if (p.type === 'error' || (p.type === 'warning' && /^cloop:/.test(line))) {
        consoleErrors.push({scenario: current, message: p.type + ': ' + line.split('\n')[0]});
      }
      break;
    }
    case 'Runtime.exceptionThrown': {
      const d = p.exceptionDetails || {};
      exceptions.push({scenario: current, message: (d.exception && d.exception.description || d.text || '').split('\n')[0]});
      break;
    }
    case 'Page.javascriptDialogOpening':
      // confirm() and prompt() block the page; nothing here wants one.
      cdp.send('Page.handleJavaScriptDialog', {accept: false}).catch(() => {});
      break;
    case 'Page.frameNavigated':
      if (!p.frame.parentId) navigations++;
      break;
    case 'Audits.issueAdded': {
      // The browser's own account of what the policy blocked: unlike the
      // page's listener it survives the document that raised it.
      const i = p.issue || {};
      if (i.code === 'ContentSecurityPolicyIssue') {
        const d = (i.details && i.details.contentSecurityPolicyIssueDetails) || {};
        cspIssues.push({scenario: current, directive: d.violatedDirective || '', blocked: d.blockedURL || '',
          type: d.contentSecurityPolicyViolationType || ''});
      }
      break;
    }
    case 'Fetch.requestPaused': {
      // While a crawl presses buttons, nothing it does may change the hub:
      // every request but a read, and the browser's own CSP reports, is
      // answered here with a refusal whose text is hostile too, so the page's
      // error paths render it.
      const m = p.request.method;
      // The page's own trail, too, always: hundreds of presses would push the
      // seeded event the Telemetry tab is checked for off its first page.
      const trail = m === 'POST' && /\/api\/telemetry(\?|$)/.test(p.request.url);
      if ((blocking || trail) && m !== 'GET' && m !== 'HEAD' && m !== 'OPTIONS' && !/\/api\/csp-report/.test(p.request.url)) {
        blocked++;
        cdp.send('Fetch.fulfillRequest', {requestId: p.requestId, responseCode: 403,
          responseHeaders: [{name: 'Content-Type', value: 'application/json'}],
          body: Buffer.from(JSON.stringify({error: CONFIG.hostile || 'refused by the sweep'})).toString('base64'),
        }).catch(() => {});
      } else {
        cdp.send('Fetch.continueRequest', {requestId: p.requestId}).catch(() => {});
      }
      break;
    }
    }
  });
}

// waitFor polls expr until it is truthy. On a timeout it says what diag, an
// expression for what the page shows instead, evaluates to — usually the
// whole diagnosis.
async function waitFor(expr, what, diag) {
  const deadline = Date.now() + waitMs;
  for (;;) {
    let v = false;
    try { v = await cdp.eval(expr); } catch (e) { /* navigating */ }
    if (v) return v;
    if (Date.now() >= deadline) {
      let said = '';
      try { said = diag ? ' — the page shows: ' + await cdp.eval(diag) : ''; } catch (e) { /* gone */ }
      throw new Error('timed out waiting for ' + what + said);
    }
    await sleep(25);
  }
}

// settled resolves once the page has rendered two frames: a
// requestAnimationFrame callback runs before its own frame is laid out.
const settled = () => cdp.eval('new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(true))))');

// idle is the readiness signal: no request in flight, through a settle, twice
// running — so a panel that renders a response and then fetches the next thing
// it needs is waited out, not caught between the two.
async function idle(what) {
  const deadline = Date.now() + waitMs;
  let quiet = 0;
  while (quiet < 2) {
    if (Date.now() >= deadline) {
      throw new Error('the page never went quiet ' + what + ': still loading ' + [...inflight.values()].join(', '));
    }
    if (inflight.size === 0) {
      await settled();
      quiet = inflight.size === 0 ? quiet + 1 : 0;
    } else {
      quiet = 0;
      await sleep(15);
    }
  }
}

async function click(sel) {
  const r = await cdp.eval(`(() => { const e = document.querySelector(${q(sel)});
    if (!e) return 'no element ' + ${q(sel)};
    e.click(); return 'ok'; })()`);
  if (r !== 'ok') throw new Error(r);
}

async function type(sel, value) {
  const r = await cdp.eval(`(() => { const e = document.querySelector(${q(sel)});
    if (!e) return 'no element ' + ${q(sel)};
    e.value = ${q(value)};
    e.dispatchEvent(new Event('input', {bubbles: true}));
    e.dispatchEvent(new Event('change', {bubbles: true}));
    return 'ok'; })()`);
  if (r !== 'ok') throw new Error(r);
}

let viewport = null;
async function setViewport(v) {
  viewport = v;
  await cdp.send('Emulation.setDeviceMetricsOverride', {
    width: v.width, height: v.height, deviceScaleFactor: v.scale, mobile: v.mobile,
  });
  // A page that overflowed at the last width was zoomed out to fit; that
  // scale must not be carried into a measurement at this one.
  await cdp.send('Emulation.resetPageScaleFactor');
  await cdp.eval('window.scrollTo(0, 0)');
  await settled();
}

async function setTheme(theme) {
  const now = await cdp.eval(`document.documentElement.getAttribute('data-theme') || 'dark'`);
  if (now !== theme) await click('#themeToggleBtn');
  await waitFor(`document.documentElement.getAttribute('data-theme') === ${q(theme)}`, 'the ' + theme + ' theme');
  await settled();
  // The Timeline redraws itself in the new colours from a fresh response.
  if (inflight.size) await idle('after switching to the ' + theme + ' theme');
}

// measure probes the current frame: the probe's own reads force a layout, so
// it needs no settle of its own beyond the one that let scripts react.
const measure = scope =>
  cdp.eval(`window.__sweep.measure(${q({w: viewport.width, h: viewport.height, scope, allow: CONFIG.allow})})`);

// shot saves what was measured, when LAYOUT_SWEEP_SHOTS names a directory: a
// finding names the element, a picture shows what it did to the page.
async function shot(name) {
  if (!CONFIG.shots) return;
  const m = await cdp.send('Page.getLayoutMetrics');
  const h = Math.min(Math.ceil(m.cssContentSize.height), 6000);
  const r = await cdp.send('Page.captureScreenshot', {format: 'png', captureBeyondViewport: true,
    clip: {x: 0, y: 0, width: viewport.width, height: h, scale: 1}});
  fs.writeFileSync(path.join(CONFIG.shots, name.replace(/[^a-z0-9_-]+/gi, '_') + '.png'), Buffer.from(r.data, 'base64'));
}

// ── Navigation ──────────────────────────────────────────────────────────────

// closeAll dismisses every open dialog through its own close path, frontmost
// first, and fails if one will not go: a dialog left open would sit over every
// later measurement.
async function closeAll() {
  for (let i = 0; i < 6; i++) {
    const top = await cdp.eval(`(() => { const t = window.topOverlay(); return t ? t.el.id || '?' : ''; })()`);
    if (!top) break;
    if (top === 'loginOverlay') await cdp.eval(`window.closeOverlay('loginOverlay')`);
    else await cdp.eval(`window.dismissTopOverlay()`);
    await settled();
  }
  const still = await cdp.eval(`(() => { const t = window.topOverlay(); return t ? t.el.id || '?' : ''; })()`);
  if (still) throw new Error('could not close the dialog ' + still);
}

async function selectProject() {
  // The fixture project, opened as a person does: from its card on the grid.
  await cdp.eval(`switchTab('projects')`);
  await waitFor(`[...document.querySelectorAll('#projList .proj-card')].some(c => c.innerText.includes(${q(F.project)}))`,
    'the fixture project on the grid');
  await cdp.eval(`(() => { const c = [...document.querySelectorAll('#projList .proj-card')]
    .find(c => c.innerText.includes(${q(F.project)})); c.click(); })()`);
  await waitFor(hasText('#projectBreadcrumb', F.project), 'the fixture project to open');
  if (!F.taskTitle) return; // a fixture with no tasks to show
  await openTab('tasks');
  // Completed tasks too: they carry the longest content a task has, its result.
  await click('#toggleCompletedBtn');
  await waitFor(hasText('#taskListFull', F.taskTitle), 'the fixture project\'s tasks');
}

async function openTab(name) {
  await cdp.eval(`switchTab(${q(name)})`);
  await idle('on the ' + name + ' tab');
}

// ── Tabs ────────────────────────────────────────────────────────────────────
//
// TAB_READY says, for every tab, what its fixture content looks like once it
// has rendered: a tab measured while it still says "Loading…" passes every
// check and proves nothing. A tab without an entry is an error.

const TAB_READY = {
  // The header's approvals badge (Task 20427) counts the fixture's pending
  // request, and its hub health indicator (Task 20434) the fixture's failing
  // check, so every tab is measured with both showing. The Spec coverage card
  // (Task 20465) shows the fixture's two musts, and the Readers section
  // (Task 20503) names the second project under both of its headings.
  'overview': `${hasContent('#goalText', F.project)} && document.getElementById('approvalsBadge').style.display !== 'none'
    && document.getElementById('hubHealthBadge').style.display !== 'none'
    && document.getElementById('reqCovCard').style.display !== 'none' && ${hasText('#statReqCov', 'of musts pass')}
    && ${hasContent('#readersList', F.readerProject)} && ${hasContent('#readableList', F.readerProject)}
    && ${hasContent('#egressBindings', F.egressSecret)} && ${hasContent('#egressActivity', F.egressHost)}`,
  'tasks': hasContent('#taskListFull', F.taskTitle),
  // A requirement whose last check failed, with its details open: the test
  // output and the commands are the long lines (Task 20458).
  // Readiness opens the first card's details, so they are measured too.
  'requirements': `(() => { const b = document.querySelector('#reqList [data-act="details"]');
    const d = document.querySelector('#reqList .req-details');
    if (b && d && d.style.display === 'none') b.click();
    return ${hasContent('#reqList', F.taskTitle)} && !!d && d.style.display !== 'none' && ${hasText('#reqList .req-details', 'exit 1')}; })()`,
  // The bound source with its failed sync and narrowing, and a test search
  // for the word its passage holds, ranked with its long title, path and
  // snippet (Task 20473). Readiness runs the search once the card is there.
  // The index keeps a title on one line, so only its head is matched.
  'knowledge': `(() => { const q = document.getElementById('knQ'), b = document.getElementById('knSearchBtn');
    if (q && b && !q.value && document.querySelector('#knBound .kn-card')) { q.value = 'ingest'; b.click(); }
    return ${hasContent('#knBound', F.source)} && ${hasContent('#knHits', F.taskTitle.slice(0, 24))}
      && !!document.querySelector('#knHits mark'); })()`,
  'queue': hasContent('#queueTable', F.taskTitle),
  'kanban': hasContent('#kanbanBoard', F.riskTaskTitle),
  'timeline': hasContent('#timelineChart', F.taskTitle.slice(0, 24)),
  'kb': hasContent('#tab-kb', F.taskTitle),
  'deps': `!!document.querySelector('#depsSvg .deps-node')`,
  // Titles past 57 characters are cut there.
  'risk-matrix': hasContent('#rmTable', F.riskTaskTitle.slice(0, 40)),
  'analytics': `!!window.Chart && document.getElementById('analyticsCharts').style.display !== 'none'`,
  'chat': hasContent('#chatMessages', F.deviceName),
  'assistant': hasContent('#assistantMessages', F.taskTitle),
  'replay': hasContent('#replayRuns', F.taskTitle),
  'provider-calls': hasContent('#pcTbody', F.model),
  'projects': hasContent('#projList', F.project),
  // With the hub's OpenRouter key's figures (Task 20551) drawn too.
  'budget': `!!document.querySelector('#diskUsageBody .du-headline') && ${hasContent('#orBudgetKey', 'Credit left')}`,
  // The device's card, and the executor pool's (Task 20486) with its runners,
  // volumes and problems.
  'executors': `${hasContent('#execList', F.deviceName)} && ${hasContent('#poolList', F.poolName)}
    && ${hasContent('#poolList', 'stuck Pending')}`,
  'secrets': `${hasContent('#secSecretsBody', F.secret)} && ${hasContent('#secORList', F.secret + '_openrouter')}`,
  'audit': `document.querySelectorAll('#auditBody .audit-row').length > 0`,
  'quotas': hasContent('#quotaBody', F.email),
  'telemetry': hasContent('#telemetryBody', F.resultMarker),
  // The Customers view (Task 20530): the customer's row with its long name,
  // its budget meter and its pool, and the billed resource nobody could be
  // given, one unbroken Azure resource ID.
  'billing': `${hasContent('#billRoot .bill-table', F.customerName)} && !!document.querySelector('#billRoot .bill-meter')
    && ${hasContent('#billRoot', 'customer_tag_unknown')}`,
  'settings': `${hasContent('#usbList', 'YubiHSM')} && !${hasContent('#buildInfoBody', 'Loading')}
    && ${hasContent('#hubHealthBody', F.deviceName)} && ${hasContent('#ksList', F.source)}`,
};

// ── Views ───────────────────────────────────────────────────────────────────
//
// VIEWS are a tab's other faces, each reached the way a person reaches it and
// measured like a tab, at the widths it names.
const VIEWS = {
  // The Requirements tab's Traceability view (Task 20465): the spec coverage,
  // the filters and the matrix — stacked rows on a phone, a table on a
  // desktop — with the fixture's long names in its tasks, commits and
  // verdicts.
  'requirements-trace': {
    widths: ['phone-320', 'phone-360', 'phone-390', 'tablet-768', 'laptop-1024', 'desktop-1280'],
    open: async () => {
      await openTab('requirements');
      await waitFor(visible('#reqViewTrace'), 'the Traceability button');
      await click('#reqViewTrace');
    },
    ready: `${hasContent('#rtCov', 'Spec coverage')} && ${hasContent('#rtTable', F.taskTitle)}
      && ${hasContent('#rtTable', '1234567abc')} && ${hasContent('#rtTable', 'deleted')}`,
    close: async () => { await cdp.eval(`(window.panelAct('requirements', 'showList'), true)`); },
  },
  // The Tasks tab's Schedules section opened (Task 20546): a schedule with its
  // long name, zone and refused firing, a review gate holding its task, and
  // one cloop turned off with its note.
  'tasks-schedules': {
    widths: ['phone-320', 'phone-360', 'phone-390', 'tablet-768', 'laptop-1024', 'desktop-1280'],
    open: async () => {
      await openTab('tasks');
      await waitFor(visible('#schedToggleBtn'), 'the Show schedules button');
      if (await cdp.eval(`document.getElementById('schedBody').hidden`)) await click('#schedToggleBtn');
    },
    ready: `${hasContent('#schedBody', F.scheduleName)} && ${hasContent('#schedBody', 'Turned off by cloop')}
      && ${hasContent('#schedBody', F.scheduleZone)} && ${hasContent('#schedBody', F.deviceName)}`,
    close: async () => { if (!(await cdp.eval(`document.getElementById('schedBody').hidden`))) await click('#schedToggleBtn'); },
  },
  // A customer's Billing view (Task 20530), opened from its row: the month's
  // tiles, the budget's meters and alert, the period's chart and tables, the
  // dedicated nodes with their Azure resource IDs and what the cloud billed.
  'billing-customer': {
    widths: ['phone-320', 'phone-360', 'phone-390', 'tablet-768', 'laptop-1024', 'desktop-1280'],
    open: async () => {
      await openTab('billing');
      await waitFor(visible('#billRoot [data-act="pick"]'), 'the customer\'s row');
      await click('#billRoot [data-act="pick"]');
    },
    ready: `${hasContent('#billUsage', F.nodeName)} && !!document.querySelector('#billUsage .bill-svg')
      && ${hasContent('#billRoot', 'alerted')} && ${hasContent('#billInvoices', 'billing system')}`,
    close: async () => { await cdp.eval(`(window.panelAct('billing', 'back'), true)`); },
  },
};

// ── Dialogs ─────────────────────────────────────────────────────────────────
//
// OPENERS is the registry of every dialog the dashboard opens, keyed by the
// overlay root's id, with a #variant where one dialog has two faces. Each
// opener reaches its dialog the way a person does where the page offers a way
// — a card's button, a tab's toolbar, a keyboard shortcut — with the fixture's
// long content in place, and resolves once the dialog shows it. The Go side
// reads the keys from this source (TestLayoutSweep_EveryDialogHasAnOpener),
// so the list cannot fall behind the page.
//
// widths narrows a dialog to the viewports where it exists at all.

// A card's button, by the action it names in the Executors tab's panel
// (deferred/executors.js, Task 20456), which forwards it to execadmin.
const execCard = act => `#execList button[data-act="${act}"]`;

async function onExecutors(act) {
  await openTab('executors');
  await waitFor(visible(execCard(act)), 'the device card\'s ' + act + ' button');
  await click(execCard(act));
}

async function onSecrets(act) {
  await openTab('secrets');
  await waitFor(visible(`#tab-secrets [data-act="${act}"]`), 'the Secrets tab\'s ' + act + ' button');
  await click(`#tab-secrets [data-act="${act}"]`);
}

// onTask presses one of a task row's own buttons on the Tasks tab.
async function onTask(fn, id) {
  await openTab('tasks');
  const sel = `#taskListFull .task-item[data-task-id="${id}"] button[data-action="${fn}"][data-arg="${id}"]`;
  await waitFor(visible(sel), 'task #' + id + '\'s ' + fn + ' button');
  await click(sel);
}

// openPoolDialog opens the Add Kubernetes pool dialog from the Executors tab
// and names a new pool, a new one each time: names are unique on a hub.
let poolDialogs = 0;
async function openPoolDialog() {
  await openTab('executors');
  await waitFor(visible('#poolSection [data-act="addPool"]'), 'the Add Kubernetes pool button');
  await click('#poolSection [data-act="addPool"]');
  await waitFor(visible('#poolName'), 'the pool form');
  await type('#poolName', 'observability-ingest-pipeline-gpu-runners-' + (++poolDialogs));
}

// openMoveDialog presses the Overview executor card's Move to… (Task 20496)
// and waits for the targets it offers.
async function openMoveDialog() {
  await openTab('overview');
  await waitFor(`${visible('#moveBtn')} && !document.getElementById('moveBtn').disabled`, 'the Move to… button');
  await click('#moveBtn');
  await waitFor(visible('#pm-body input[name="pmTarget"]'), 'the targets of a move');
}

// openSchedules opens the Tasks tab's Schedules section and waits for the
// fixture's schedule (Task 20546).
async function openSchedules() {
  await openTab('tasks');
  await waitFor(visible('#schedToggleBtn'), 'the Show schedules button');
  if (await cdp.eval(`document.getElementById('schedBody').hidden`)) await click('#schedToggleBtn');
  await waitFor(visible('#schedBody [data-act="edit"]'), 'the schedule\'s Edit button');
}

const OPENERS = {
  'loginOverlay': {
    // Only a token hub shows it, and a token hub cannot serve its own bundle
    // before sign-in (/assets answers 401), so it is raised directly.
    open: async () => {
      await cdp.eval(`window.openOverlay('loginOverlay', {focus: '#loginTokenInput'})`);
      await type('#loginTokenInput', F.token);
    },
    ready: visible('#loginTokenInput'),
  },
  'mobileNavOverlay': {
    widths: ['phone-320', 'phone-360', 'phone-390'],
    open: async () => { await waitFor(visible('#hamburgerBtn'), 'the hamburger'); await click('#hamburgerBtn'); },
    ready: visible('#mobileNavOverlay .mobile-nav-close'),
  },
  'voiceModalBackdrop': {
    open: async () => { await openTab('overview'); await click('#micBtn'); },
    ready: visible('#voiceRecordBtn'),
  },
  'replayDiffModal': {
    open: async () => {
      await openTab('replay');
      await waitFor(visible('#replayRuns .replay-row'), 'a replay run');
      await click('#replayRuns .replay-row');
    },
    ready: hasText('#replayDiffModal', F.replayOutput),
  },
  'pcModal': {
    open: async () => {
      await openTab('provider-calls');
      await waitFor(visible('#pcTbody [data-act="show"]'), 'a provider call');
      await click('#pcTbody [data-act="show"]');
    },
    ready: hasText('#pcModal', F.promptMarker),
  },
  'new-project-overlay': {
    open: async () => {
      await openTab('projects');
      await waitFor(visible('[data-action="openNewProjectModal"]'), 'the New project button');
      await click('[data-action="openNewProjectModal"]');
    },
    ready: visible('#new-project-overlay input'),
  },
  'executor-picker-overlay': {
    open: async () => { await openTab('overview'); await cdp.eval(`window.openExecutorPickerModal()`); },
    ready: hasText('#executor-picker-overlay', F.deviceName),
  },
  'provider-model-overlay': {
    open: async () => { await openTab('overview'); await cdp.eval(`window.openProviderModelModal()`); },
    ready: visible('#provider-model-overlay select'),
  },
  'provider-model-overlay#openrouter': {
    // The OpenRouter model picker in its place (Task 20551): the list open
    // and full of the catalog's long names, at a phone's, a tablet's and a
    // desktop's width.
    widths: ['phone-360', 'tablet-768', 'desktop-1280'],
    open: async () => {
      await openTab('overview');
      await cdp.eval(`window.openProviderModelModal()`);
      await waitFor(visible('#pmProvider'), 'the provider select');
      await cdp.eval(`(() => { const s = document.getElementById('pmProvider'); s.value = 'openrouter';
        s.dispatchEvent(new Event('change', {bubbles: true})); return true; })()`);
      await waitFor(visible('#pmModelOrQ'), 'the OpenRouter model picker');
      await cdp.eval(`(document.getElementById('pmModelOrQ').focus(), true)`);
      await type('#pmModelOrQ', '');
    },
    ready: `${visible('#pmModelOrList')} && document.querySelectorAll('#pmModelOrList [role="option"]').length >= 20
      && ${hasContent('#pmModelOrList', F.orName)} && ${hasContent('#pmModelOrQ + .or-list + .or-hint', 'OpenRouter models')}`,
  },
  'review-gate-overlay': {
    open: async () => { await openTab('overview'); await cdp.eval(`window.openReviewGateModal()`); },
    ready: visible('#rgEnabled'),
  },
  'goal-edit-overlay': {
    open: async () => { await openTab('overview'); await cdp.eval(`window.openGoalEditModal()`); },
    ready: `(document.getElementById('goalEditInput') || {}).value === ${q(F.goal)}`,
  },
  'instructions-edit-overlay': {
    open: async () => { await openTab('overview'); await cdp.eval(`window.openInstructionsEditModal()`); },
    ready: `(document.getElementById('instructionsEditInput') || {}).value === ${q(F.instructions)}`,
  },
  'delete-modal-overlay': {
    open: async () => { await onTask('removeTask', F.taskID); },
    ready: visible('#delete-modal-overlay button'),
  },
  'modal-overlay': {
    // The edit dialog; adding a task is the Tasks tab's own form.
    open: async () => { await onTask('openEditModal', F.taskID); },
    ready: `(document.getElementById('modalTitle_') || {}).value === ${q(F.taskTitle)}`,
  },
  'td-overlay': {
    open: async () => {
      await openTab('tasks');
      await click(`#taskListFull .task-item[data-task-id="${F.taskID}"] .task-title`);
    },
    // The knowledge its run cited (Task 20473) is drawn by a script of its
    // own, after the rest.
    ready: `${taskDrawn()} && ${hasContent('#td-cite', F.source)}`,
  },
  'at-overlay': {
    // Over the task details it is opened from, as the page does.
    open: async () => {
      await openTab('tasks');
      await cdp.eval(`window.openTaskDetails(${F.taskID})`);
      await waitFor(taskDrawn(), 'the task details');
      await cdp.eval(`window.taskDetailsAttach()`);
    },
    ready: visible('#at-screen'),
  },
  'dr-overlay': {
    // Over the edit dialog of a task that already has a description: the
    // only case where dictation asks how to apply what it heard.
    open: async () => {
      await onTask('openEditModal', F.taskID);
      await waitFor(`(document.getElementById('modalDesc') || {}).value.length > 0`, 'the description');
      await cdp.eval(`window.openDictateApply(${q(F.transcript)})`);
    },
    ready: hasText('#dr-overlay', F.transcriptMarker),
  },
  'dc-overlay': {
    open: async () => { await onTask('splitTask', F.pendingTaskID); },
    ready: visible('#dc-overlay button'),
  },
  // Draft requirements (Task 20462), from the Requirements tab's toolbar: the
  // fixture's two drafts await approval, with their test and what the rules'
  // lint says of them — the second repeats the first.
  'rd-overlay': {
    open: async () => {
      await openTab('requirements');
      await waitFor(visible('#tab-requirements .kb-tab-toolbar [data-act="draftOpen"]'), 'the Draft requirements button');
      await click('#tab-requirements .kb-tab-toolbar [data-act="draftOpen"]');
    },
    ready: `${hasContent('#rdReview', F.draftTitle)} && ${hasText('#rdReview', 'nearly word for word')}`,
  },
  // "Confirm it's you" (Task 20448) opens on a privileged request refused for
  // want of a recent sign-in, which a hub without sign-on never answers; it is
  // raised as the bundle's 401 handler raises it, its refusal left unhandled
  // for the sweep's Escape to settle.
  'ra-overlay': {
    open: async () => {
      await cdp.eval(`(window.panelAct('reauth', 'ask', {details: {max_age_seconds: 5400}}, null).catch(() => {}), true)`);
    },
    ready: visible('#ra-go'),
  },
  'newfeat-overlay': {
    open: async () => {
      await openTab('overview');
      await waitFor(visible('#newFeatureBtn'), 'the New feature button');
      await click('#newFeatureBtn');
    },
    ready: visible('#nfName'),
  },
  'featpr-overlay': {
    open: async () => {
      await openTab('overview');
      await waitFor(visible('#featuresList [data-act="pr"]'), 'a feature row');
      await click('#featuresList [data-act="pr"]');
    },
    ready: visible('#fprSubmit'),
  },
  'delfeat-overlay': {
    open: async () => {
      await openTab('overview');
      await waitFor(visible('#featuresList [data-act="remove"]'), 'a feature row');
      await click('#featuresList [data-act="remove"]');
    },
    ready: visible('#delfeat-overlay button'),
  },
  'delproj-overlay': {
    open: async () => {
      await openTab('projects');
      await cdp.eval(`(() => { const c = [...document.querySelectorAll('#projList .proj-card')]
        .find(c => c.innerText.includes(${q(F.project)}));
        c.querySelector('[data-action="projectDelete"]').click(); })()`);
    },
    ready: hasText('#delproj-overlay', F.project),
  },
  'hiddenproj-overlay': {
    open: async () => {
      await openTab('settings');
      await waitFor(`(() => { const b = document.getElementById('hiddenProjectsBtn'); return !!b && !b.disabled; })()`,
        'the hidden-projects button');
      await click('#hiddenProjectsBtn');
    },
    ready: hasText('#hiddenProjectsList', F.hiddenProject),
  },
  'cmd-backdrop': {
    open: async () => { await cdp.key('k', 'KeyK', 75, 2); },
    ready: visible('#cmd-input'),
  },
  'help-backdrop': {
    open: async () => { await cdp.eval(`window.openHelpModal()`); },
    ready: visible('#help-backdrop .help-row-keys'),
  },
  'enroll-overlay': {
    // Submitted, so the dialog shows what it is for: the join command, which
    // is the longest unbroken thing the hub ever prints.
    open: async () => {
      await openTab('executors');
      await click(`#tab-executors button[data-action="openEnrollModal"]`);
      await waitFor(visible('#enrollName'), 'the enrollment form');
      await type('#enrollName', F.deviceName);
      await click('#enrollSubmitBtn');
    },
    ready: `${textOf('#enrollCommand')}.includes('cloop executor')`,
  },
  // The Add Kubernetes pool dialog (Task 20486), its form with the volume
  // fields open and long values typed, then its result: the notice, the
  // credential and — on a hub over HTTPS — the install commands. This hub is
  // plain HTTP, so the result says why there are none and shows the
  // credential, one unbroken word.
  'pool-overlay#form': {
    open: async () => {
      await openPoolDialog();
      await type('#poolLabels', 'region=eu-central-observability-ingest, gpu=a100-80gb-sxm4');
      await type('#poolAudience', 'user:' + F.email + ', group:internal_platform_observability_ingest');
      await click('#poolPersist');
    },
    ready: visible('#poolStorageClass'),
  },
  'pool-overlay': {
    open: async () => {
      await openPoolDialog();
      await click('#poolPersist');
      await click('#poolSubmitBtn');
    },
    ready: hasText('#poolResult', 'shown once'),
  },
  // The pool dialog opened from the Billing tab for a new customer (Task
  // 20530): the customer's fields, its budget, and nodes of its own on AKS,
  // with long values typed.
  'pool-overlay#customer': {
    open: async () => {
      await openTab('billing');
      await waitFor(visible('#billRoot [data-act="newCustomer"]'), 'the New customer button');
      await click('#billRoot [data-act="newCustomer"]');
      await waitFor(visible('#pcName'), 'the new customer\'s fields');
      await type('#pcName', F.customerName);
      await type('#poolName', 'observability-ingest-pipeline-dedicated-' + (++poolDialogs));
      await click('#poolNodes');
      await type('#pnRG', 'MC_internal_platform_observability_ingest_rg_westeurope');
      await type('#pnCluster', 'aks_internal_platform_observability_ingest_westeurope');
    },
    ready: `${visible('#pnTenant')} && ${visible('#pcMarkup')}`,
  },
  // A customer's billing, from its Billing view's Edit billing… (Task 20530).
  'bill-edit-overlay': {
    open: async () => {
      await openTab('billing');
      await waitFor(visible('#billRoot [data-act="pick"]'), 'the customer\'s row');
      await click('#billRoot [data-act="pick"]');
      await waitFor(visible('#billRoot [data-act="edit"]'), 'the Edit billing… button');
      await click('#billRoot [data-act="edit"]');
      await type('#beReason', F.taskTitle);
    },
    ready: `${visible('#beMarkup')} && ${hasContent('#beTitle', F.customerName)}`,
  },
  'forwarder-enroll-overlay': {
    // Submitted, so the dialog shows the one thing it is for: the command to
    // run on the on-prem device, the longest unbroken string here.
    open: async () => {
      await openTab('executors');
      await click(`#tab-executors button[data-action="openForwarderEnroll"]`);
      await waitFor(visible('#fwdName'), 'the forwarder enrollment form');
      await type('#fwdName', F.deviceName);
      await type('#fwdUSB', '1050:0030');
      await click('#fwdEnrollSubmitBtn');
    },
    ready: `${textOf('#fwdEnrollCommand')}.includes('cloop forward')`,
  },
  'forwarder-bind-overlay': {
    // A device forwarder's Bind dialog (Task 20430), opened from its card,
    // with the project list it chooses from filled in.
    open: async () => {
      await openTab('executors');
      await waitFor(visible(`#tab-executors button[data-action="forwarderBind"]`), 'the forwarder card\'s Bind button');
      await click(`#tab-executors button[data-action="forwarderBind"]`);
      await waitFor(visible('#fwdBindProject'), 'the forwarder bind form');
    },
    ready: `(document.getElementById('fwdBindProject') || {options: []}).options.length > 0`,
  },
  'executor-detail-overlay': {
    open: async () => { await onExecutors('detail'); },
    ready: `!!document.querySelector('#execDetailBody .exec-detail-verdict')`,
  },
  'executor-sandbox-overlay': {
    open: async () => { await onExecutors('sandbox'); },
    ready: `(document.getElementById('execSandboxImage') || {}).value === ${q(F.image)}`,
  },
  'executor-virtual-overlay': {
    open: async () => { await onExecutors('virtual'); },
    ready: hasText('#executor-virtual-overlay', F.virtualName),
  },
  'executor-firewall-overlay': {
    open: async () => { await onExecutors('firewall'); },
    ready: visible('#efwAllow'),
  },
  'executor-limits-overlay': {
    open: async () => { await onExecutors('limits'); },
    ready: visible('#execLimitsMemory'),
  },
  'executor-audience-overlay': {
    open: async () => { await onExecutors('audience'); },
    ready: visible('#execAudienceValue'),
  },
  'executor-labels-overlay': {
    open: async () => { await onExecutors('labels'); },
    ready: visible('#execLabelsInput'),
  },
  'ks-overlay': {
    // Settings → Knowledge sources' Edit on the fixture's source (Task 20473):
    // its long name, address and spaces in the form, the credential picker
    // filled from the secret store.
    open: async () => {
      await openTab('settings');
      await waitFor(visible('#ksList [data-ks="edit"]'), 'the knowledge source\'s Edit button');
      await click('#ksList [data-ks="edit"]');
    },
    ready: `(document.getElementById('ksName') || {}).value === ${q(F.source)}
      && !!document.querySelector('#ksCred option[value="__new"]')`,
  },
  'secret-overlay': {
    open: async () => { await onSecrets('openSecretModal'); },
    ready: visible('#secretName'),
  },
  // The proxy-only credential's form (Task 20542), with its biggest scheme:
  // an SSH certificate, its pin and the host-key fetch.
  'secret-overlay#egress': {
    open: async () => {
      await onSecrets('openSecretModal');
      await type('#secretName', F.egressSpare + '_cert');
      await type('#secretKind', 'egress_credential');
      await waitFor(visible('#ecScheme'), 'the proxy-only credential\'s form');
      await type('#ecScheme', 'ssh_certificate');
      await waitFor(visible('#ecF_certificate'), 'the SSH certificate\'s fields');
      await type('#ecF_username', 'observability_ingest_pipeline_deploy_bot');
      await type('#ecF_certificate', 'ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAI' + 'A'.repeat(180));
      await type('#ecKnownHosts', F.egressHost + ' ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI' + 'B'.repeat(40));
      await type('#ecFetchHost', F.egressHost);
    },
    ready: `${visible('#ecKnownHosts')} && ${visible('#ecFetchBtn')}`,
  },
  // Binding a proxy-only credential to the project (Task 20542): the spare
  // credential, a long https destination and an ssh one with its options.
  'egress-bind-overlay': {
    open: async () => {
      await openTab('overview');
      await waitFor(visible('#egressBindBtn'), 'the Bind a credential button');
      await click('#egressBindBtn');
      await waitFor(visible('#egBindSecret'), 'the bind dialog');
      const r = await cdp.eval(`(() => { const s = document.getElementById('egBindSecret');
        const o = Array.from(s.options).find(x => x.value && !x.disabled && x.textContent.indexOf(${q(F.egressSpare)}) === 0);
        if (!o) return 'no bindable ' + ${q(F.egressSpare)};
        s.value = o.value; s.dispatchEvent(new Event('change', {bubbles: true})); return 'ok'; })()`);
      if (r !== 'ok') throw new Error(r);
      await type('#egBindDests [data-egd="url"]', 'https://' + F.egressHost + '/v2/tenants/internal_platform_observability/ingest/batches');
      await type('#egBindDests [data-egd="methods"]', 'GET, POST, PUT, PATCH, DELETE');
      await click('#egress-bind-overlay [data-eg="addDest"]');
      await cdp.eval(`(() => { const u = document.querySelectorAll('#egBindDests [data-egd="url"]');
        const e = u[u.length - 1]; e.value = 'ssh://' + ${q(F.egressHost)} + ':2222';
        e.dispatchEvent(new Event('input', {bubbles: true})); })()`);
    },
    ready: `${visible('#egBindSubmit')} && ${visible('#egBindDests .eg-dest-row:last-child [data-egd="branches"]')}`,
  },
  'grant-overlay': {
    open: async () => { await onSecrets('openGrantModal'); },
    ready: visible('#grantSubject'),
  },
  // Sharing a Claude credential (Task 20533). The sweep's hub has no single
  // sign-on, so none of its secrets can be shared and no row offers Share: the
  // dialog is opened over the fixture's secret as its panel would, and lays out
  // the reason it cannot be shared beside the fixture's long name.
  'share-overlay': {
    open: async () => {
      await openTab('secrets');
      await waitFor(`!!document.querySelector('[data-sec-audit]')`, 'a stored secret');
      await cdp.eval(`window.panelAct('secrets', 'openShareModal',
        document.querySelector('[data-sec-audit]').getAttribute('data-sec-audit'))`);
    },
    ready: visible('#shareBlocked'),
  },
  'token-overlay': {
    // Minted, so the dialog shows the one-time plaintext token.
    open: async () => {
      await onSecrets('openTokenModal');
      await waitFor(visible('#tokenName'), 'the token form');
      await type('#tokenName', F.tokenName);
      await cdp.eval(`(() => { const s = document.getElementById('tokenRoles');
        if (s.options.length) s.options[0].selected = true;
        s.dispatchEvent(new Event('change', {bubbles: true})); })()`);
      await click('#tokenSubmitBtn');
    },
    ready: `/^cloop_pat_/.test((document.getElementById('tokenPlaintext') || {}).value || '')`,
  },
  'request-overlay': {
    open: async () => { await onSecrets('openRequestModal'); },
    ready: visible('#requestSubject'),
  },
  // The approvals inbox the header badge opens (Task 20427): the fixture's
  // pending request, with its long justification, is waiting on the sweep's
  // administrator.
  'approvals-overlay': {
    open: async () => {
      await cdp.eval(`window.panelAct('approvals', 'open')`);
      await waitFor(`!!document.querySelector('#approvalsList li')`, 'the fixture request in the approvals inbox');
    },
    ready: visible('#approvals-overlay [data-act="close"]'),
  },
  'request-decide-overlay': {
    open: async () => {
      await openTab('secrets');
      await waitFor(`!!document.querySelector('[data-req-approve]')`, 'a request to decide');
      await click('[data-req-approve]');
    },
    ready: visible('#request-decide-overlay [data-act="submitDecision"]'),
  },
  // The Move dialog (Task 20496): the targets with the devices' long names
  // and the notice of the fixture's last move; the preflight's findings for a
  // move onto the hub's host — blockers, a warning to accept and what is
  // carried, with the forwarded device's long names; and that last move's
  // result, with its steps and its cleanup.
  'pm-overlay': {
    open: async () => { await openMoveDialog(); },
    ready: `${hasText('#pm-body', F.virtualName)} && ${hasText('#pm-body', 'Review it')}`,
  },
  'pm-overlay#review': {
    open: async () => {
      await openMoveDialog();
      await cdp.eval(`(() => { const r = [...document.querySelectorAll('#pm-body input[name="pmTarget"]')]
        .find(i => !i.disabled && i.closest('label').innerText.includes('host')); r.click(); return true; })()`);
      await waitFor(`!document.getElementById('pmCheck').disabled`, 'the Review button');
      await click('#pmCheck');
    },
    ready: `${hasText('#pm-body', 'Blocks the move')} && ${hasText('#pm-body', 'I accept this')} && ${hasText('#pm-body', 'Carried by the move')}`,
  },
  'pm-overlay#result': {
    open: async () => {
      await openMoveDialog();
      await click('#pm-body [data-act="review"]');
    },
    ready: `${hasText('#pm-body', 'Clean up')} && ${hasText('#pm-body', F.deviceName)}`,
  },
  // The schedule dialog (Task 20546): editing the fixture's schedule, with its
  // long name, zone, task and the preview of its next firings; and a new one
  // started from a preset, with the presets' row.
  'sc-overlay': {
    open: async () => {
      await openSchedules();
      // The fixture's schedule by its name: the list is sorted by name, and
      // the hostile fixture's names sort the other one first.
      const card = await cdp.eval(`(() => { const c = [...document.querySelectorAll('#schedBody .sc-card')]
        .find(c => (c.querySelector('.sc-name') || {}).textContent === ${q(F.scheduleName)}); return c ? c.id : ''; })()`);
      if (!card) throw new Error('the fixture\'s schedule is not listed');
      await click('#' + card + ' [data-act="edit"]');
    },
    ready: `${visible('#sc-box')} && ${hasText('#sc-preview', F.scheduleZone)} && ${hasText('#sc-preview', 'every weekday')}`,
  },
  'sc-overlay#new': {
    open: async () => {
      await openSchedules();
      await click('#schedBody [data-act="add"]');
      await waitFor(visible('#sc-presets [data-act="preset"]'), 'the presets');
      await click('#sc-presets [data-act="preset"]');
    },
    ready: `${visible('#sc-presets')} && ${hasText('#sc-preview', 'every Monday')}`,
  },
  'harness-cred-overlay': {
    open: async () => {
      await openTab('overview');
      await waitFor(visible('#harnessCredCard'), 'the Claude credential card');
      await click('#harnessCredCard');
    },
    ready: visible('#hcSecret'),
  },
};

// ── The run ─────────────────────────────────────────────────────────────────

async function sweepScenario(out, name, scope, viewports, before) {
  const rec = {name, measurements: []};
  out.scenarios.push(rec);
  current = name;
  const t0 = Date.now();
  try {
    for (const v of viewports) {
      await setViewport(v);
      // The opener's own requests are waited out in full; after a resize
      // only a request it set off is, so a quiet page is measured at once.
      if (before && v === viewports[0]) {
        await before();
        await idle('opening ' + name);
      } else if (inflight.size) {
        await idle('measuring ' + name + ' at ' + v.name);
      }
      const m = await measure(scope);
      m.viewport = v.name;
      m.theme = 'light';
      rec.measurements.push(m);
      await shot(name + '-' + v.name);
      if (v.name === CONFIG.dark_viewport) {
        await setTheme('dark');
        const d = await measure(scope);
        await shot(name + '-' + v.name + '-dark');
        d.viewport = v.name;
        d.theme = 'dark';
        rec.measurements.push(d);
        await setTheme('light');
      }
    }
  } catch (e) {
    rec.error = String(e && e.stack || e);
  }
  rec.ms = Date.now() - t0;
  return rec;
}

// ── The XSS crawl ───────────────────────────────────────────────────────────

// quiet waits for what a press set off, but no longer than a press deserves:
// a control that starts a request the hub never answers must not stall the
// crawl for WAIT_MS.
async function quiet(before) {
  const deadline = Date.now() + 1500;
  const fresh = () => [...inflight.keys()].some(k => !before.has(k));
  try { await settled(); } catch (e) { /* navigating */ }
  while (fresh() && Date.now() < deadline) await sleep(15);
  try { await settled(); } catch (e) { /* navigating */ }
}

// within runs fn with waitFor and idle allowed ms rather than WAIT_MS: a
// state a press left the page in shows quickly, and a page that cannot reach
// it is booted again rather than waited on.
async function within(ms, fn) {
  const was = waitMs;
  waitMs = ms;
  try { return await fn(); } finally { waitMs = was; }
}

// boot loads the dashboard and opens the fixture project, as main does first.
async function boot() {
  // From the defaults: a press may have flipped a remembered preference —
  // completed tasks hidden, a filter set — that the openers assume.
  try { await cdp.eval('localStorage.clear(); sessionStorage.clear()'); } catch (e) { /* not on the page */ }
  await cdp.send('Page.navigate', {url: BASE + '/'});
  await waitFor(`typeof window.switchTab === 'function' && typeof window.__sweep === 'object' &&
    sessionStorage.getItem('cloop_resume') === null`, 'the dashboard to boot');
  await idle('after boot');
  await selectProject();
}

// drain collects what the page recorded into rec.
async function drain(rec) {
  let d;
  try { d = await cdp.eval('window.__xssCrawl.drain()'); } catch (e) { return; }
  if (!d) return;
  rec.csp.push(...d.csp);
  rec.opened.push(...d.opened);
  if (d.xss !== null) rec.xss.push(d.xss);
}

// brief is an error's message, cut to a breadcrumb's length.
function brief(e) {
  return String(e && e.message || e).replace(/\s+/g, ' ').slice(0, 600);
}

// crawlScenario opens a scenario and presses every control in scope. A press
// that leaves the scenario — closes the dialog, switches the tab, navigates
// away — is undone by opening it again before the next one; a control that is
// not there once it is open again is reported as skipped.
async function crawlScenario(out, name, scope, open) {
  const rec = {name, controls: 0, pressed: 0, links: 0, reboots: 0, why: [], skipped: [], csp: [], opened: [], xss: [], findings: []};
  out.scenarios.push(rec);
  current = name;
  const t0 = Date.now();
  // A breadcrumb on stderr, which the test prints only when the crawl fails:
  // a driver killed at its deadline otherwise says nothing about where it
  // stalled.
  if (XSS) process.stderr.write('crawl: ' + name + '\n');
  let nav = navigations;
  // enter reaches the scenario: from wherever the last press left the page if
  // it can, quickly, and from a fresh page if not.
  const enter = async () => {
    blocking = false;
    try {
      await within(6000, async () => { await open(); await idle('opening ' + name); });
    } catch (e) {
      rec.reboots++;
      // Why, in the record and on the breadcrumb trail: idle names the
      // requests that had not returned, which is the thing to know when a
      // stall follows.
      rec.why.push(brief(e));
      if (XSS) process.stderr.write('crawl: ' + name + ' reboots: ' + brief(e) + '\n');
      await boot();
      await open();
      await idle('opening ' + name);
    }
    nav = navigations;
  };
  try {
    await enter();
    const controls = await cdp.eval(`window.__xssCrawl.list(${q(scope)})`);
    rec.controls = controls.length;
    blocking = true;
    for (const c of controls.slice(0, CONFIG.max_presses || 80)) {
      if (navigations !== nav || !await cdp.eval(`window.__xssCrawl.present(${q(c.path)})`).catch(() => false)) {
        await drain(rec);
        await enter();
        blocking = true;
        if (!await cdp.eval(`window.__xssCrawl.present(${q(c.path)})`)) { rec.skipped.push(c.label); continue; }
      }
      const before = new Set(inflight.keys());
      const r = await cdp.eval(`window.__xssCrawl.activate(${q(c.path)}, ${q(CONFIG.hostile)})`).catch(() => 'navigated');
      if (r === 'ok' || r === 'navigated') rec.pressed++;
      else if (r === 'link') rec.links++;
      await quiet(before);
    }
    blocking = false;
    if (navigations === nav) rec.findings = await cdp.eval('window.__xssCrawl.inspect()');
    await drain(rec);
  } catch (e) {
    rec.error = String(e && e.stack || e);
    if (XSS) process.stderr.write('crawl: ' + name + ' failed: ' + brief(e) + '\n');
  }
  blocking = false;
  rec.ms = Date.now() - t0;
  if (XSS) process.stderr.write('crawl: ' + name + ' done in ' + rec.ms + 'ms\n');
  return rec;
}

// crawlAll is mode "xss": every tab, the header around them, and every dialog,
// at one width. Then a control: one inline handler, injected and pressed, which
// both the page's recorder and the browser's issue log must see — the run's
// zeros mean nothing unless that one is counted.
async function crawlAll(out) {
  await cdp.send('Fetch.enable', {patterns: [{urlPattern: '*'}]});
  await cdp.send('Audits.enable');
  await cdp.send('Page.setInterceptFileChooserDialog', {enabled: true}).catch(() => {});
  await cdp.send('Page.setDownloadBehavior', {behavior: 'deny'}).catch(() => {});
  const v = CONFIG.viewports[CONFIG.viewports.length - 1];
  await setViewport(v);
  if (CONFIG.cookie) {
    // A signed-in user's session, minted by the test through the provider.
    await cdp.send('Network.setCookie', {name: 'cloop_session', value: CONFIG.cookie, url: BASE, httpOnly: true});
  }
  process.stderr.write('crawl: boot\n');
  await boot();
  // A narrower crawl a test names itself: a tab, what shows it is ready, and
  // the part of the page to press.
  for (const sc of CONFIG.scenarios || []) {
    await crawlScenario(out, sc.name, sc.scope, async () => {
      await closeAll();
      await openTab(sc.tab);
      await waitFor(sc.ready, sc.name + '\'s content');
    });
  }
  for (const tab of CONFIG.scenarios ? [] : CONFIG.tabs) {
    await crawlScenario(out, 'tab:' + tab, ['#tab-' + tab], async () => {
      await closeAll();
      if (!TAB_READY[tab]) throw new Error('TAB_READY has no entry for the ' + tab + ' tab');
      await openTab(tab);
      await waitFor(TAB_READY[tab], 'the ' + tab + ' tab\'s content');
    });
  }
  if (!CONFIG.scenarios) {
    await crawlScenario(out, 'header', ['header', '#filterBar', '#presenceBar'], async () => {
      await closeAll();
      await openTab('tasks');
    });
  }
  for (const [key, op] of Object.entries(CONFIG.scenarios ? {} : OPENERS)) {
    const id = key.split('#')[0];
    const vw = op.widths ? CONFIG.viewports.find(x => op.widths.includes(x.name)) : v;
    if (!vw) continue;
    await setViewport(vw);
    await crawlScenario(out, 'dialog:' + key, ['#' + id], async () => {
      await closeAll();
      await op.open();
      await waitFor(`window.isOverlayOpen(${q(id)})`, 'the ' + key + ' dialog to open');
      await waitFor(op.ready, 'the ' + key + ' dialog\'s content');
    });
    await setViewport(v);
  }
  try { await closeAll(); } catch (e) { await boot(); }

  // The control.
  const ctl = {name: 'control', csp: [], opened: [], xss: [], findings: []};
  current = 'control';
  await cdp.eval(`(() => { const b = document.createElement('button'); b.id = 'xssControl';
    b.setAttribute('onclick', "window.__xss = 'control'"); document.body.appendChild(b); b.click(); })()`);
  await waitFor('window.__csp.length > 0', 'the control violation to be recorded');
  await drain(ctl);
  out.control = ctl;
  out.csp_issues = cspIssues;
  out.blocked = blocked;
}

async function main() {
  const out = {scenarios: [], allow_seen: [], openers: Object.keys(OPENERS), views: Object.keys(VIEWS)};
  const launched = await launchChrome();
  cdp = launched.cdp;
  const t0 = Date.now();
  try {
    track();
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Network.enable');
    await cdp.send('Page.addScriptToEvaluateOnNewDocument', {source: PROBE});
    if (XSS) await cdp.send('Page.addScriptToEvaluateOnNewDocument', {source: XSS_PROBE});
    // The Assistant tab keeps its conversation in the session, so the fixture's
    // goes there; and a resume marker whose removal says boot is done.
    await cdp.send('Page.addScriptToEvaluateOnNewDocument', {source: `try {
      sessionStorage.setItem('cloop_resume', '{"at":0}');
      sessionStorage.setItem('cloop_assistant_history', ${q(JSON.stringify(F.assistant))});
      localStorage.setItem('cloop-theme', 'light');
    } catch (e) {}`});
    if (XSS) {
      await crawlAll(out);
      out.exceptions = exceptions;
      out.elapsed_ms = Date.now() - t0;
      return JSON.stringify(out);
    }
    const vps = CONFIG.viewports;
    await setViewport(vps[vps.length - 1]);
    await cdp.send('Page.navigate', {url: BASE + '/'});
    await waitFor(`typeof window.switchTab === 'function' && typeof window.__sweep === 'object' &&
      sessionStorage.getItem('cloop_resume') === null`, 'the dashboard to boot');
    await idle('after boot');
    await selectProject();
    out.boot_ms = Date.now() - t0;

    const allowSeen = new Set();
    const noteAllowed = async () => {
      for (const s of await cdp.eval(`window.__sweep.seen(${q(CONFIG.allow)})`)) allowSeen.add(s);
    };

    const only = CONFIG.only ? new Set(CONFIG.only) : null;
    for (const tab of CONFIG.tabs) {
      if (only && !only.has('tab:' + tab)) continue;
      const rec = await sweepScenario(out, 'tab:' + tab, ['body'], vps, async () => {
        if (!TAB_READY[tab]) throw new Error('TAB_READY has no entry for the ' + tab + ' tab');
        await openTab(tab);
        await waitFor(TAB_READY[tab], 'the ' + tab + ' tab\'s content',
          `JSON.stringify(document.getElementById('tab-' + ${q(tab)}).innerText.slice(0, 300))`);
      });
      if (!rec.error) await noteAllowed();
    }

    for (const [key, op] of Object.entries(VIEWS)) {
      if (only && !only.has('view:' + key)) continue;
      const rec = await sweepScenario(out, 'view:' + key, ['body'], vps.filter(v => op.widths.includes(v.name)), async () => {
        await op.open();
        await waitFor(op.ready, 'the ' + key + ' view\'s content');
      });
      if (!rec.error) await noteAllowed();
      try { await op.close(); } catch (e) { rec.error = (rec.error ? rec.error + '; ' : '') + String(e); }
    }

    for (const [key, op] of Object.entries(OPENERS)) {
      if (only && !only.has(key)) continue;
      const id = key.split('#')[0];
      const views = op.widths ? vps.filter(v => op.widths.includes(v.name)) : vps;
      const rec = await sweepScenario(out, 'dialog:' + key, ['#' + id], views, async () => {
        await closeAll();
        await op.open();
        await waitFor(`window.isOverlayOpen(${q(id)})`, 'the ' + key + ' dialog to open');
        await waitFor(op.ready, 'the ' + key + ' dialog\'s content');
      });
      if (!rec.error) await noteAllowed();
      try { await closeAll(); } catch (e) { rec.error = (rec.error ? rec.error + '; ' : '') + String(e); }
    }
    out.allow_seen = [...allowSeen];
    out.exceptions = exceptions;
    out.scripts = scriptsFetched;
    out.console = consoleErrors;

    // ── The gate's own fixture ──
    // A page broken on purpose, once in each way the gate exists to catch,
    // beside the two things it must let through, measured by the same probe
    // at the narrowest width. A document of its own, so that what it proves
    // does not depend on the dashboard: on a dashboard that overflows, the
    // page zooms out and its controls go unmeasured. nowrap throughout, so no
    // inherited wrapping can mend the fixture. The document overflow goes in
    // last and alone, for the same reason.
    const v0 = vps[0];
    await setViewport(v0);
    const fixture = '<!DOCTYPE html><meta name="viewport" content="width=device-width,initial-scale=1">' +
      '<body style="margin:8px"><div id="sweepSelfTest" style="font:14px sans-serif;white-space:nowrap">' +
      '<div id="stClip" style="width:120px;overflow:hidden">' + 'x'.repeat(60) + '</div>' +
      // In a box of its own that clips, so that the spill cannot widen the page.
      '<div style="width:250px;overflow:hidden"><div style="display:flex;width:200px">' +
        '<span id="stSpill" style="min-width:0">' + 'y'.repeat(60) + '</span></div></div>' +
      '<div id="stScroll" style="width:150px;overflow-x:auto">' + 'z '.repeat(80) + '</div>' +
      '<button id="stButton" style="position:fixed;top:40px;left:' + (v0.width - 40) + 'px;width:120px">Off the edge</button>' +
      '<div id="stEllipsis" style="width:120px;overflow:hidden;text-overflow:ellipsis">' + 'e'.repeat(60) + '</div>' +
      '<div id="stAllowed" class="sweep-selftest-allowed" style="width:150px;overflow-x:auto">' + 'a '.repeat(80) + '</div>' +
      '</div></body>';
    await cdp.send('Page.navigate', {url: 'data:text/html;charset=utf-8,' + encodeURIComponent(fixture)});
    await waitFor(`document.readyState === 'complete' && !!document.getElementById('sweepSelfTest')`, 'the self-test page');
    await cdp.eval(PROBE);
    await settled();
    const selfAllow = CONFIG.allow.concat([{selector: '.sweep-selftest-allowed', max_width: 0}]);
    const selfMeasure = () => cdp.eval(`window.__sweep.measure(${q({w: v0.width, h: v0.height,
      scope: ['#sweepSelfTest'], allow: selfAllow})})`);
    out.self_test = await selfMeasure();
    await cdp.eval(`(() => { const w = document.createElement('div'); w.id = 'stWide';
      w.style.cssText = 'width:${v0.width + 200}px;height:4px';
      document.getElementById('sweepSelfTest').append(w); })()`);
    await settled();
    out.self_test_wide = await selfMeasure();
  } catch (e) {
    out.error = String(e && e.stack || e);
    // What the page had recorded when it failed: a hostile string that ran
    // on the way in is the likeliest reason a crawl cannot open its project.
    if (XSS) {
      try { out.at_error = await cdp.eval('window.__xssCrawl.drain()'); } catch (e2) { /* gone */ }
    }
  } finally {
    out.elapsed_ms = Date.now() - t0;
    try { cdp.ws.close(); } catch (e) { /* already closed */ }
    await closeChrome(launched.proc, launched.dir);
  }
  return JSON.stringify(out);
}

// Exit once stdout has drained: the report is far larger than a pipe's
// buffer, and process.exit straight after a write to a pipe truncates it.
main().then(s => process.stdout.write(s, () => process.exit(0)), e => {
  process.stdout.write(JSON.stringify({error: String(e && e.stack || e)}), () => process.exit(1));
});
