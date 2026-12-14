// sandbox_browser.js — drives the per-executor Sandbox panel in a real browser
// (Task 20307).
//
// The task this file belongs to asks that sandbox configuration be performable
// *through the UI*. That is a claim about a form, and the only honest way to test
// a claim about a form is to fill it in.
//
// testdata/domshim.js runs the real bundle and would answer "does the page call
// the right endpoint". It cannot answer the two questions this panel actually
// turns on:
//
//   * whether the container fields are reachable at all. They live behind
//     `style.display` driven by the mode selector's change event, and the shim
//     models no layout — an element it reports as present may be one a user can
//     never see or type into.
//   * whether a real `change` on a real <select> runs the handler. The mode
//     selector is wired with an inline onchange, and the bundle lives inside an
//     IIFE: a handler that was not exported onto window is a no-op that a shim
//     calling the function directly would never notice. That exact bug class
//     cost Tasks 20065 and 20033.
//
// So this drives Chromium over CDP against a real hub, sets the mode the way a
// user does, types into the fields that appear, clicks Save, and then asks the
// hub what it stored. No stubbed endpoints: the executor API, the control-plane
// database and the audit trail are all the real ones.
//
// Usage: node sandbox_browser.js <chrome-binary> <base-url> <executor-id>
// Prints one JSON document on stdout: {scenario: {...}, ...}.

'use strict';

const {spawn} = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const CHROME = process.argv[2];
const BASE = process.argv[3];
const EXEC_ID = process.argv[4];
// A device whose own operator limited it to gVisor containers (Task 20553),
// when the Go side seeded one.
const LIMITED_ID = process.argv[5] || '';

const sleep = ms => new Promise(r => setTimeout(r, ms));

// How long Chrome gets to report its DevTools port, in 50 ms polls: 90 s.
// A cold start on a CI runner that is also running three race-instrumented
// test binaries has taken longer than the 30 s this used to allow (Task 20372).
const CHROME_START_POLLS = 1800;

// Chrome runs in its own process group (spawned detached), so one signal takes
// its helpers with it; killing only the browser leaves them writing into a
// profile that is being deleted.
function killChrome(proc) {
  try { process.kill(-proc.pid, 'SIGKILL'); } catch (_) {
    try { proc.kill('SIGKILL'); } catch (_) { /* already gone */ }
  }
}

// closeChrome kills Chrome, waits for it to be gone (bounded, and unref'd so
// the wait cannot hold node open) and removes the profile, retrying while the
// last helpers let go of it. Best effort: cleanup never fails a run.
async function closeChrome(proc, dir) {
  killChrome(proc);
  if (proc.exitCode === null && proc.signalCode === null) {
    await new Promise(r => { proc.once('exit', r); setTimeout(r, 5000).unref(); });
  }
  try { fs.rmSync(dir, {recursive: true, force: true, maxRetries: 10, retryDelay: 100}); } catch (_) { /* best effort */ }
}

// WAIT_MS bounds each wait for the page to reach a state; it is how long to
// keep looking before giving up, not a pause a healthy run sits out. Every
// round trip this panel makes opens the control-plane database, which under
// -race on a 4-core box with the CPU saturated takes seconds rather than the
// milliseconds a quiet machine needs. 30s leaves ample margin over that, and
// the handful of waits a run makes stay inside the 4-minute bound the Go side
// puts on this driver even if every one of them expires.
const WAIT_MS = 30000;

// waitFor polls a page expression until it is truthy or WAIT_MS passes, and
// reports which. The fixed sleeps it replaces were sized on a quiet machine:
// under load the panel's own requests land after the sleep has expired, and
// the driver then typed into a form that was about to be overwritten.
async function waitFor(cdp, expr) {
  const deadline = Date.now() + WAIT_MS;
  for (;;) {
    if (await cdp.eval(expr)) return true;
    if (Date.now() >= deadline) return false;
    await sleep(50);
  }
}

// ── a minimal CDP client ────────────────────────────────────────────────────
//
// The same shape as ptt_browser.js's. Duplicated rather than shared because
// these drivers are standalone node scripts with no module system between them,
// and a require() across testdata/ would make each one's "run this file" story
// depend on the other's layout.

class CDP {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    ws.addEventListener('message', ev => {
      const msg = JSON.parse(ev.data);
      if (msg.id === undefined) return;
      const p = this.pending.get(msg.id);
      if (!p) return;
      this.pending.delete(msg.id);
      msg.error ? p.reject(new Error(msg.error.message)) : p.resolve(msg.result);
    });
  }
  send(method, params) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      // Cleared on the reply: a timer left armed keeps node alive for its
      // whole span after the last command, which cost every run of this
      // driver up to 20 s (Task 20372).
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
    const r = await this.send('Runtime.evaluate', {
      expression: expr, awaitPromise: true, returnByValue: true,
    });
    if (r.exceptionDetails) {
      throw new Error('eval failed: ' + JSON.stringify(r.exceptionDetails.exception || r.exceptionDetails));
    }
    return r.result.value;
  }
}

async function launchChrome() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloop-sandbox-'));
  const proc = spawn(CHROME, [
    '--headless=new',
    '--remote-debugging-port=0',
    '--user-data-dir=' + dir,
    // Root on this project's dev box, unprivileged in CI. See ptt_browser.js.
    '--no-sandbox',
    '--disable-dev-shm-usage',
    '--disable-gpu',
    'about:blank',
  ], {stdio: ['ignore', 'ignore', 'pipe'], detached: true});

  let stderr = '';
  proc.stderr.on('data', d => { stderr += d.toString(); });

  // A launch that fails after the spawn must take Chrome with it. Left
  // running, it holds this process's stderr pipe open, node never exits,
  // and the Go test waiting on node hangs until the package timeout — the
  // 20-minute CI hang Task 20340 traced to a Chrome slow to report its port.
  try {
    const portFile = path.join(dir, 'DevToolsActivePort');
    let port = 0;
    for (let i = 0; i < CHROME_START_POLLS && !port; i++) {
      await sleep(50);
      if (proc.exitCode !== null) throw new Error('chrome exited: ' + stderr);
      try {
        const txt = fs.readFileSync(portFile, 'utf8').split('\n');
        if (txt[0] && txt[0].trim()) port = Number(txt[0].trim());
      } catch (e) { /* not written yet */ }
    }
    if (!port) throw new Error('chrome never reported a debugging port within ' + CHROME_START_POLLS * 50 / 1000 + 's: ' + stderr);

    const list = await (await fetch('http://127.0.0.1:' + port + '/json/list', {signal: AbortSignal.timeout(15000)})).json();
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
    killChrome(proc);
    throw e;
  }
}

// ── helpers ─────────────────────────────────────────────────────────────────

// visible asks the browser, not the DOM. offsetParent is null for anything an
// ancestor has display:none'd, which is exactly how the container fields are
// hidden — a querySelector hit would report them present either way.
const visibleExpr = id =>
  `(() => { const e = document.getElementById(${JSON.stringify(id)});
     if (!e) return false;
     return !!(e.offsetParent || e.getClientRects().length); })()`;

// setSelect changes a <select> the way a user does: assign, then dispatch the
// real change event. Calling the handler directly would pass even if the inline
// onchange names a function that is not on window.
const setSelectExpr = (id, value) =>
  `(() => { const e = document.getElementById(${JSON.stringify(id)});
     if (!e) return 'no element';
     e.value = ${JSON.stringify(value)};
     e.dispatchEvent(new Event('change', {bubbles: true}));
     return e.value; })()`;

const setInputExpr = (id, value) =>
  `(() => { const e = document.getElementById(${JSON.stringify(id)});
     if (!e) return 'no element';
     e.value = ${JSON.stringify(value)};
     e.dispatchEvent(new Event('input', {bubbles: true}));
     return e.value; })()`;

async function boot(cdp) {
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  await cdp.send('Page.navigate', {url: BASE + '/'});
  // Wait for the bundle to have defined the shim this deferred dialog is
  // reached through (Task 20386). Polling a function's existence rather than a
  // load event is what makes this robust to deferred script tags.
  if (!await waitFor(cdp, `typeof window.panelAct === 'function'`)) {
    throw new Error('window.panelAct never appeared — the panel is unreachable');
  }
}

// openPanel opens the dialog for our executor, or for id when given.
//
// It makes the card button's call — panelAct, which fetches the deferred
// dialog first (Task 20386) — with an index rather than clicking the button,
// because the Executors tab renders from a fetch this driver would have to
// race. The dialog's own controls are pressed as a user would, so their
// data-act wiring is what the scenarios exercise.
async function openPanel(cdp, id) {
  const target = id || EXEC_ID;
  // Seed the module-level cache the card indices resolve against, then open
  // index 0. Assigning through a setter the bundle exposes is not possible —
  // execData is IIFE-local — so the panel is opened by the same call the button
  // makes, with the executor looked up from the live API instead.
  await cdp.eval(`(async () => {
    const r = await fetch('/api/executors');
    const d = await r.json();
    window.__execs = (d && d.executors) || [];
  })()`);
  const idx = await cdp.eval(`(() => {
    const list = window.__execs || [];
    for (let i = 0; i < list.length; i++) {
      if (list[i].id === ${JSON.stringify(target)}) return i;
    }
    return -1;
  })()`);
  if (idx < 0) throw new Error('executor ' + target + ' is not in /api/executors');

  await cdp.eval(`window.loadExecutors && window.loadExecutors()`);
  // Retried until the panel's own fetch of /api/executors has populated
  // execData, so the index the driver resolved refers to the same list the
  // page holds: until then openExecutorSandbox finds no executor at that index
  // and returns without opening anything.
  const opened = await waitFor(cdp,
    `(async () => { try { await window.panelAct('execadmin', 'openExecutorSandbox', ${idx}); } catch (e) { return false; }
       const o = document.getElementById('executor-sandbox-overlay');
       return !!o && o.style.display !== 'none'; })()`);
  if (!opened) throw new Error('the sandbox overlay never opened');

  // The dialog opens on a cleared form and fills it when its GET answers. A
  // user sees the form arrive; this waits for the same thing, because anything
  // set before then is overwritten by the fill. That is what the fixed sleep
  // here used to lose to: on a loaded machine the GET answered after the
  // driver had already chosen container mode, the fill put the stored mode
  // back, and the container fields hid again — failing a gate whose panel
  // worked.
  //
  // The engine list is the observable: the cleared form offers only
  // "Auto-detect", and the fill appends every engine the backend accepts. A GET
  // that fails fills nothing and says so in the warning line instead.
  const answered = await waitFor(cdp, `(() => {
    const engine = document.getElementById('execSandboxEngine');
    const warn = document.getElementById('execSandboxWarn');
    return (!!engine && engine.options.length > 1)
      || (!!warn && warn.style.display !== 'none' && warn.textContent !== '');
  })()`);
  if (!answered) throw new Error('the sandbox form was never filled from its GET');
}

async function closePanel(cdp) {
  await cdp.eval(`window.panelAct('execadmin', 'closeExecutorSandbox')`);
}

// pressSave clicks the dialog's own Save button.
async function pressSave(cdp) {
  const r = await cdp.eval(`(() => {
    const b = document.querySelector('#executor-sandbox-overlay [data-act="saveExecutorSandbox"]');
    if (!b) return false;
    b.click();
    return true; })()`);
  if (!r) throw new Error('the sandbox dialog has no Save button');
}

// fetchJSON reads a JSON answer from the hub. A 429 is waited out and asked
// again: five scenarios' worth of dashboard traffic from one address reaches
// the hub's per-IP rate limit, and a limiter's refusal is not the answer the
// scenario asked for.
async function fetchJSON(cdp, url) {
  return cdp.eval(`(async () => {
    for (let i = 0; i < 50; i++) {
      const r = await fetch(${JSON.stringify(url)});
      if (r.status !== 429) return await r.json();
      await new Promise(res => setTimeout(res, 200));
    }
    return {error: 'rate limited throughout'};
  })()`);
}

// ── scenarios ───────────────────────────────────────────────────────────────

const results = {};

async function scenarioContainerFieldsAppearWithTheMode(cdp) {
  await openPanel(cdp);

  const hiddenAtFirst = !(await cdp.eval(visibleExpr('execSandboxContainerFields')));

  // No wait after a selection: dispatchEvent runs the change handler before it
  // returns, and visibleExpr asks for layout, which the browser computes on
  // demand from the style the handler just set.
  await cdp.eval(setSelectExpr('execSandboxMode', 'container'));
  const shownForContainer = await cdp.eval(visibleExpr('execSandboxContainerFields'));
  const runtimeTypable = await cdp.eval(visibleExpr('execSandboxRuntime'));
  const engineTypable = await cdp.eval(visibleExpr('execSandboxEngine'));

  await cdp.eval(setSelectExpr('execSandboxMode', 'host'));
  const hiddenForHost = !(await cdp.eval(visibleExpr('execSandboxContainerFields')));

  results.container_fields_follow_the_mode = {
    hidden_at_first: hiddenAtFirst,
    shown_for_container: shownForContainer,
    runtime_typable: runtimeTypable,
    engine_typable: engineTypable,
    hidden_for_host: hiddenForHost,
  };
  await closePanel(cdp);
}

async function scenarioSaveContainerMode(cdp) {
  await openPanel(cdp);

  await cdp.eval(setSelectExpr('execSandboxMode', 'container'));
  // podman is offered because the backend allowlists it, whether or not this
  // device reported it — see the engine hint in the panel.
  const engineSet = await cdp.eval(setSelectExpr('execSandboxEngine', 'podman'));
  const runtimeSet = await cdp.eval(setInputExpr('execSandboxRuntime', 'kata'));
  const imageSet = await cdp.eval(setInputExpr('execSandboxImage', 'ghcr.io/acme/sandbox:v3'));

  await pressSave(cdp);
  // The save closes the dialog once the PUT has answered, and reloads the
  // fleet; both are async.
  const closed = await waitFor(cdp,
    `(() => { const o = document.getElementById('executor-sandbox-overlay');
       return !o || o.style.display === 'none'; })()`);

  // The real question: what does the hub now say? Read it back through the API
  // rather than off the screen, because the screen is what we just typed.
  const after = await fetchJSON(cdp, '/api/executors/' + encodeURIComponent(EXEC_ID) + '/sandbox');

  results.save_persists_container_mode = {
    engine_set: engineSet,
    runtime_set: runtimeSet,
    image_set: imageSet,
    dialog_closed: closed,
    stored_mode: (after && after.settings && after.settings.mode) || '',
    stored_engine: (after && after.settings && after.settings.engine) || '',
    stored_runtime: (after && after.settings && after.settings.runtime) || '',
    stored_image: (after && after.settings && after.settings.image) || '',
    configured: !!(after && after.configured),
    set_by: (after && after.set_by) || '',
  };
}

async function scenarioReopenShowsWhatWasSaved(cdp) {
  await openPanel(cdp);
  results.reopen_shows_saved_values = {
    mode: await cdp.eval(`(document.getElementById('execSandboxMode')||{}).value || ''`),
    engine: await cdp.eval(`(document.getElementById('execSandboxEngine')||{}).value || ''`),
    runtime: await cdp.eval(`(document.getElementById('execSandboxRuntime')||{}).value || ''`),
    image: await cdp.eval(`(document.getElementById('execSandboxImage')||{}).value || ''`),
    // Container mode was saved, so the fields must be open on reopen without
    // the user touching the selector.
    fields_visible: await cdp.eval(visibleExpr('execSandboxContainerFields')),
  };
  await closePanel(cdp);
}

async function scenarioRejectedRuntimeKeepsTheStoredValue(cdp) {
  await openPanel(cdp);
  await cdp.eval(setSelectExpr('execSandboxMode', 'container'));
  // A path, which the backend refuses: it would turn "name a runtime" into
  // "name a binary the engine runs as root".
  await cdp.eval(setInputExpr('execSandboxRuntime', '/tmp/evil'));
  // Wait for the refusal to have been handled before looking, or "the dialog
  // is still open" is true only because the PUT has not answered yet. The
  // page reports a refused save as an error toast; the toast is cleared first
  // so the one waited for is this save's, not a leftover from an earlier one.
  await cdp.eval(`(() => { const t = document.getElementById('toast');
    if (t) { t.className = ''; t.textContent = ''; } })()`);
  await pressSave(cdp);
  await waitFor(cdp, `(() => { const t = document.getElementById('toast');
    return !!t && t.classList.contains('err') && t.textContent !== ''; })()`);

  const after = await fetchJSON(cdp, '/api/executors/' + encodeURIComponent(EXEC_ID) + '/sandbox');
  results.rejected_runtime_changes_nothing = {
    // The dialog stays open on a refused save, so the admin can fix the field.
    dialog_still_open: await cdp.eval(
      `(() => { const o = document.getElementById('executor-sandbox-overlay');
         return !!o && o.style.display !== 'none'; })()`),
    stored_runtime: (after && after.settings && after.settings.runtime) || '',
  };
  await closePanel(cdp);
}

// scenarioDeviceLimitLocksWhatItFixes opens the dialog for a device whose own
// operator limited it to containers under runsc (Task 20553): the dialog says
// so, locks the mode and the runtime to the limit, leaves the rest editable,
// and a save within the limit is stored.
async function scenarioDeviceLimitLocksWhatItFixes(cdp) {
  if (!LIMITED_ID) return;
  await openPanel(cdp, LIMITED_ID);
  // The limit note is drawn by the same fill the engine list waits on.
  await waitFor(cdp, visibleExpr('execSandboxLimit'));
  const field = id => cdp.eval(`(() => { const e = document.getElementById(${JSON.stringify(id)});
    return e ? {value: e.value, disabled: !!e.disabled} : null; })()`);
  const mode = await field('execSandboxMode');
  const runtime = await field('execSandboxRuntime');
  const engine = await field('execSandboxEngine');
  const network = await field('execSandboxNetwork');
  const note = await cdp.eval(`(document.getElementById('execSandboxLimit')||{}).textContent || ''`);
  const fieldsVisible = await cdp.eval(visibleExpr('execSandboxContainerFields'));

  await cdp.eval(setInputExpr('execSandboxNetwork', 'bridge'));
  await pressSave(cdp);
  const closed = await waitFor(cdp,
    `(() => { const o = document.getElementById('executor-sandbox-overlay');
       return !o || o.style.display === 'none'; })()`);
  const after = await fetchJSON(cdp, '/api/executors/' + encodeURIComponent(LIMITED_ID) + '/sandbox');

  results.device_limit_locks_what_it_fixes = {
    limit_note: note,
    mode: mode && mode.value, mode_locked: !!(mode && mode.disabled),
    runtime: runtime && runtime.value, runtime_locked: !!(runtime && runtime.disabled),
    engine_locked: !!(engine && engine.disabled),
    network_locked: !!(network && network.disabled),
    fields_visible: fieldsVisible,
    dialog_closed: closed,
    stored_mode: (after && after.settings && after.settings.mode) || '',
    stored_runtime: (after && after.settings && after.settings.runtime) || '',
    stored_network: (after && after.settings && after.settings.network) || '',
  };
}

async function main() {
  const {cdp, proc, dir} = await launchChrome();
  try {
    await boot(cdp);
    await scenarioContainerFieldsAppearWithTheMode(cdp);
    await scenarioSaveContainerMode(cdp);
    await scenarioReopenShowsWhatWasSaved(cdp);
    await scenarioRejectedRuntimeKeepsTheStoredValue(cdp);
    await scenarioDeviceLimitLocksWhatItFixes(cdp);
    process.stdout.write(JSON.stringify(results, null, 2));
  } finally {
    await closeChrome(proc, dir);
  }
}

main().then(() => process.exit(0), err => {
  process.stdout.write(JSON.stringify({error: {message: String(err && err.message || err)}}, null, 2));
  process.exit(1);
});
