// schedules_browser.js — a project's Schedules section and its dialog, in a
// real browser against a real hub (Task 20546).
//
// What only a browser shows: that the section's script is fetched when the
// section is first opened and not by the Tasks tab, that the dialog takes
// focus, offers the presets and previews — as the hub's parser reads it — what
// the expression fires and its next five firings, that a definition the hub
// refuses says why both in the preview and on Save, that Run now creates a
// task whose badge opens the section on its schedule, that a change made
// elsewhere reaches the section by push alone with no polling, and that the
// dialog fits a 360px phone.
//
// The Go side asks the hub what it stored. With a third argument the driver
// also saves screenshots there.
//
// Usage: node schedules_browser.js <chrome-binary> <base-url> [screenshot-dir]
// Prints one JSON document on stdout.

'use strict';

const {spawn} = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const CHROME = process.argv[2];
const BASE = process.argv[3];
const SHOTS = process.argv[4] || '';

const sleep = ms => new Promise(r => setTimeout(r, ms));

// How long Chrome gets to report its DevTools port, in 50 ms polls: 90 s
// (Task 20372).
const CHROME_START_POLLS = 1800;

// How long to keep looking for a state the page should reach; never a pause a
// healthy run sits out. Under a loaded -race run a hub round trip takes seconds.
const WAIT_MS = 30000;

// A minimal CDP client, as in add_task_browser.js, that also hands events to
// listeners.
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
      clearTimeout(p.timer);
      msg.error ? p.reject(new Error(msg.error.message)) : p.resolve(msg.result);
    });
  }
  on(fn) { this.handlers.push(fn); }
  send(method, params) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      // Cleared when the answer arrives: left pending, each call's timer held
      // node open for up to 20 s after the driver had finished.
      const timer = setTimeout(() => {
        if (this.pending.delete(id)) reject(new Error(method + ' timed out'));
      }, 20000);
      this.pending.set(id, {resolve, reject, timer});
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

// killChrome takes the browser's whole process group: a helper outliving the
// browser goes on writing into the profile while it is deleted.
function killChrome(proc) {
  try { process.kill(-proc.pid, 'SIGKILL'); } catch (_) {
    try { proc.kill('SIGKILL'); } catch (_) { /* already gone */ }
  }
}

async function launchChrome() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloop-schedules-'));
  const proc = spawn(CHROME, [
    '--headless=new',
    '--remote-debugging-port=0',
    '--user-data-dir=' + dir,
    '--no-sandbox',
    '--disable-dev-shm-usage',
    '--disable-gpu',
    '--window-size=1400,1000',
    'about:blank',
  ], {stdio: ['ignore', 'ignore', 'pipe'], detached: true});

  let stderr = '';
  proc.stderr.on('data', d => { stderr += d.toString(); });

  // A launch that fails after the spawn must take Chrome with it, or node never
  // exits and the Go test hangs to the package timeout (Task 20340).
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

    const list = await (await fetch('http://127.0.0.1:' + port + '/json/list',
      {signal: AbortSignal.timeout(15000)})).json();
    const page = list.find(t => t.type === 'page');
    if (!page) throw new Error('no page target');

    const ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((res, rej) => {
      const timer = setTimeout(() => rej(new Error('cdp connect timed out')), 15000);
      ws.addEventListener('open', () => { clearTimeout(timer); res(); }, {once: true});
      ws.addEventListener('error', () => { clearTimeout(timer); rej(new Error('cdp connect failed')); }, {once: true});
    });
    return {cdp: new CDP(ws), proc, dir};
  } catch (e) {
    killChrome(proc);
    throw e;
  }
}

// ── helpers ─────────────────────────────────────────────────────────────────

const q = s => JSON.stringify(s);
const text = sel => `((document.querySelector(${q(sel)}) || {}).textContent || '')`;
const visible = sel => `(() => { const e = document.querySelector(${q(sel)});
  return !!e && e.getClientRects().length > 0; })()`;

// waitFor polls a page expression until it is truthy. On a timeout it reports
// diag, an expression for what the page was showing instead.
async function waitFor(cdp, expr, what, diag) {
  const deadline = Date.now() + WAIT_MS;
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

// click scrolls an element into view and clicks its centre with the mouse,
// once it is laid out and on top — a control covered by another element (the
// sticky header, a toast) fails here the way it would fail a user.
//
// The page can still move the element between that check and the press, which
// are separate round trips. The socket's connect burst ends with the presence
// bar, which boot does not wait for and which pushes the whole tab down 33 px:
// a press made as it landed fell on the tab's background, nothing was posted,
// and the wait for the new gate timed out with no toast (CI, on 4c022890). So
// the check arms a guard on the window that lets through the mousedown and
// click that reach the element and swallows any that do not, which keeps a
// moved press from setting off whatever slid under the pointer; a swallowed
// press is aimed and made again.
async function click(cdp, sel) {
  const deadline = Date.now() + WAIT_MS;
  let why = '';
  for (let i = 0; i === 0 || Date.now() < deadline; i++) {
    if (i) await sleep(50);
    const pt = await cdp.eval(`(() => {
      const e = document.querySelector(${q(sel)});
      if (!e) return null;
      e.scrollIntoView({block: 'center'});
      const r = e.getBoundingClientRect();
      if (!r.width || !r.height) return null;
      return {x: r.left + r.width / 2, y: r.top + r.height / 2};
    })()`);
    if (!pt) { why = 'nothing clickable at ' + sel; continue; }
    const armed = await cdp.eval(`(() => {
      const e = document.elementFromPoint(${pt.x}, ${pt.y});
      const want = document.querySelector(${q(sel)});
      if (!e || !want || !(e === want || want.contains(e))) return false;
      const seen = {}, types = ['mousedown', 'mouseup', 'click'];
      const guard = ev => {
        if (!ev.isTrusted) return; // the page's own clicks are not the press
        seen[ev.type] = ev.target === want || want.contains(ev.target);
        if (!seen[ev.type]) { ev.preventDefault(); ev.stopImmediatePropagation(); }
      };
      types.forEach(t => window.addEventListener(t, guard, true));
      // The click is dispatched with the mouseup, before the release returns;
      // the pause covers a press that brought no click at all.
      window.__pressSeen = () => new Promise(res => setTimeout(() => {
        types.forEach(t => window.removeEventListener(t, guard, true));
        res(seen);
      }, 'click' in seen ? 0 : 100));
      return true;
    })()`);
    if (!armed) { why = sel + ' is covered by another element'; continue; }
    for (const type of ['mousePressed', 'mouseReleased']) {
      await cdp.send('Input.dispatchMouseEvent', {type, x: pt.x, y: pt.y, button: 'left', clickCount: 1});
    }
    // The click decides: it is what runs the control's action, and it reaches
    // the element only when the press began and ended inside it.
    const seen = await cdp.eval(`window.__pressSeen()`);
    if (seen.click === true) return;
    why = 'click' in seen ? sel + ' moved between the aim and the press' : 'a press on ' + sel + ' brought no click';
  }
  throw new Error(why);
}


async function shot(cdp, name) {
  if (!SHOTS) return;
  const r = await cdp.send('Page.captureScreenshot', {format: 'png'});
  fs.writeFileSync(path.join(SHOTS, name + '.png'), Buffer.from(r.data, 'base64'));
}

// type sets a field's value as typing it would, firing its input event.
async function type(cdp, sel, value) {
  const r = await cdp.eval(`(() => { const e = document.querySelector(${q(sel)});
    if (!e) return 'no element ' + ${q(sel)};
    e.focus(); e.value = ${q(value)};
    e.dispatchEvent(new Event('input', {bubbles: true}));
    return 'ok'; })()`);
  if (r !== 'ok') throw new Error(r);
}

const fetchedExpr = `performance.getEntriesByType('resource').some(e =>
  new URL(e.name).pathname.startsWith('/assets/schedules.'))`;
const previewHead = `((document.querySelector('#sc-preview strong') || {}).textContent || '')`;
const toastText = `document.getElementById('toast').textContent`;
const cardText = `((document.querySelector('#schedBody .sc-card') || {}).innerText || '')`;
const dialogOpen = `window.isOverlayOpen('sc-overlay')`;

const results = {};

async function main() {
  const {cdp, proc, dir} = await launchChrome();
  // confirm() asks before Run now and Delete: a person says yes.
  cdp.on(msg => {
    if (msg.method === 'Page.javascriptDialogOpening') {
      cdp.send('Page.handleJavaScriptDialog', {accept: true}).catch(() => {});
    }
  });
  try {
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    // Boot's last step, resumeView, removes this stale marker: its absence
    // says boot is done choosing a tab.
    await cdp.send('Page.addScriptToEvaluateOnNewDocument', {
      source: `try { sessionStorage.setItem('cloop_resume', '{"at":0}'); } catch (e) {}`,
    });
    await cdp.send('Page.navigate', {url: BASE + '/'});
    await waitFor(cdp, `typeof window.switchTab === 'function' && sessionStorage.getItem('cloop_resume') === null`,
      'the dashboard to boot');
    await cdp.eval(`window.switchTab('tasks')`);
    await waitFor(cdp, visible('#schedToggleBtn'), 'the Show schedules button');
    await waitFor(cdp, `!!document.querySelector('#taskListFull .task-item')`, 'the task list');
    results.fetched_on_boot = await cdp.eval(fetchedExpr);

    // Open the section: its script arrives, and it is empty.
    await click(cdp, '#schedToggleBtn');
    await waitFor(cdp, `${text('#schedBody')}.includes('No schedules yet')`, 'the empty section', text('#schedBody'));
    results.empty = await cdp.eval(text('#schedBody'));
    results.fetched_on_open = await cdp.eval(fetchedExpr);

    // A new schedule, from the security scan preset.
    await click(cdp, '#schedBody [data-act="add"]');
    await waitFor(cdp, dialogOpen, 'the dialog to open');
    results.focus_in_dialog = await cdp.eval(`document.getElementById('sc-box').contains(document.activeElement)`);
    results.presets = await cdp.eval(`[...document.querySelectorAll('#sc-presets [data-act="preset"]')].map(b => b.textContent)`);
    await click(cdp, '#sc-presets [data-act="preset"]');
    await waitFor(cdp, `${previewHead}.startsWith('every Monday at 03:00')`, 'the preset\'s preview', `document.getElementById('sc-preview').innerText`);
    results.preset_preview = await cdp.eval(previewHead);
    results.preview_times = await cdp.eval(`document.querySelectorAll('#sc-preview li').length`);

    // An expression past the floor: the preview says why, and so does Save.
    await type(cdp, '#sc-cron', '* * * * *');
    await waitFor(cdp, `${text('#sc-preview')}.includes('floor')`, 'the floor refusal', text('#sc-preview'));
    results.floor_error = await cdp.eval(text('#sc-preview'));
    await click(cdp, '#sc-save');
    await waitFor(cdp, `${text('#sc-err')}.includes('floor')`, 'Save\'s refusal', text('#sc-err'));
    results.save_error = await cdp.eval(text('#sc-err'));

    // Every Monday at 09:00 in Berlin, implementing the project's requirement.
    await type(cdp, '#sc-cron', '0 9 * * 1');
    await type(cdp, '#sc-tz', 'Europe/Berlin');
    await waitFor(cdp, `${previewHead} === 'every Monday at 09:00 Europe/Berlin'`, 'the edited preview', previewHead);
    results.edited_preview = await cdp.eval(previewHead);
    await waitFor(cdp, `!!document.querySelector('#sc-reqs input[type=checkbox]')`, 'the requirements to link', text('#sc-reqs'));
    await click(cdp, '#sc-reqs input[type=checkbox]');
    await shot(cdp, 'schedules-dialog');
    await click(cdp, '#sc-save');
    await waitFor(cdp, `!${dialogOpen} && ${cardText}.includes('Security scan')`, 'the saved schedule', text('#schedBody'));
    results.card = await cdp.eval(cardText);
    results.card_zone = await cdp.eval(text('#schedBody .sc-zone'));
    await shot(cdp, 'schedules-section');

    // Run now: a task, carrying the schedule's badge.
    await click(cdp, '#schedBody [data-act="run"]');
    await waitFor(cdp, `${toastText}.startsWith('Created task')`, 'the run now toast', toastText);
    results.run_toast = await cdp.eval(toastText);
    const badge = '#taskListFull .task-item[data-task-id="2"] [data-action="openSchedule"]';
    await waitFor(cdp, visible(badge), 'the new task\'s schedule badge', `document.getElementById('taskListFull').innerText`);
    results.badge = await cdp.eval(text(badge));
    // Closed, the section is opened again by the badge, on the schedule.
    await click(cdp, '#schedToggleBtn');
    await waitFor(cdp, `document.getElementById('schedBody').hidden`, 'the section to close');
    await click(cdp, badge);
    await waitFor(cdp, `!document.getElementById('schedBody').hidden && !!document.querySelector('#schedBody .sc-card.sc-focus')`,
      'the badge to open its schedule', text('#schedBody'));
    results.section_reopened = await cdp.eval(`!document.getElementById('schedBody').hidden`);
    results.focused_card = await cdp.eval(`!!document.querySelector('#schedBody .sc-card.sc-focus')`);
    await click(cdp, '#schedBody [data-act="hist"]');
    // Read in the step that waits for it: a push may redraw the section at
    // any moment.
    results.history = await waitFor(cdp, `(() => { const e = document.querySelector('#schedBody .sc-firings');
      return e && e.innerText.includes('Created task #2') ? e.innerText : ''; })()`, 'the history', text('#schedBody'));

    // Pause it here.
    await click(cdp, '#schedBody [data-act="flip"]');
    await waitFor(cdp, `${cardText}.includes('Paused')`, 'the paused card', cardText);
    results.paused = await cdp.eval(cardText);

    // The pause's own push reads the list once more, a moment later: let it.
    await sleep(1000);
    // Nothing changes for two seconds: the section reads nothing. Then a
    // change made elsewhere — not through the section — arrives by push.
    await cdp.eval(`(() => { window.__reads = 0; const f = window.fetch;
      window.fetch = function (u, o) {
        if (String(u).includes('/schedules') && (!o || !o.method || o.method === 'GET')) window.__reads++;
        return f.apply(this, arguments);
      }; return true; })()`);
    await sleep(2000);
    results.reads_while_quiet = await cdp.eval(`window.__reads`);
    const id = await cdp.eval(`document.querySelector('#schedBody .sc-card').id.slice(3)`);
    await cdp.eval(`new Promise(res => { const x = new XMLHttpRequest();
      x.open('POST', '/api/projects/0/schedules/' + ${q(id)} + '/enable');
      x.setRequestHeader('Content-Type', 'application/json'); x.onload = () => res(x.status); x.send('{}'); })`);
    await waitFor(cdp, `${cardText}.includes('On')`, 'the pushed change', cardText);
    results.pushed_pause = await cdp.eval(cardText);

    // On a phone the dialog fits, and its Save can be pressed.
    await cdp.send('Emulation.setDeviceMetricsOverride', {width: 360, height: 780, deviceScaleFactor: 3, mobile: true});
    await click(cdp, '#schedBody [data-act="edit"]');
    await waitFor(cdp, dialogOpen, 'the dialog on a phone');
    results.phone_overflow = await cdp.eval(`document.documentElement.scrollWidth - window.innerWidth`);
    // What is painted over Save: inert takes the page behind a dialog out of
    // hit testing, so a control drawn over Save — the Tasks tab's floating
    // add button — would not be found by elementFromPoint. Each element that
    // could be is asked where it is instead.
    results.phone_save_on_top = await cdp.eval(`(() => { const b = document.getElementById('sc-save');
      b.scrollIntoView({block: 'center'}); const r = b.getBoundingClientRect();
      const e = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
      const z = el => +getComputedStyle(el).zIndex || 0;
      const box = document.getElementById('sc-overlay');
      const over = [...document.querySelectorAll('body *')].filter(el => {
        if (box.contains(el) || el.id === 'toast' || getComputedStyle(el).position !== 'fixed') return false;
        const o = el.getBoundingClientRect();
        return o.width && o.height && getComputedStyle(el).display !== 'none' && getComputedStyle(el).visibility !== 'hidden' &&
          o.left < r.right && o.right > r.left && o.top < r.bottom && o.bottom > r.top && z(el) >= z(box);
      });
      return !!e && (e === b || b.contains(e)) && r.right <= window.innerWidth && over.length === 0; })()`);
    await shot(cdp, 'schedules-phone-dialog');
    await click(cdp, '#sc-box [data-act="close"]');
    await waitFor(cdp, `!${dialogOpen}`, 'the dialog to close');
    await shot(cdp, 'schedules-phone-section');
    await cdp.send('Emulation.clearDeviceMetricsOverride');

    // Delete it.
    await click(cdp, '#schedBody [data-act="del"]');
    await waitFor(cdp, `${text('#schedBody')}.includes('No schedules yet')`, 'the section after the delete', text('#schedBody'));
    results.after_delete = await cdp.eval(text('#schedBody'));
  } finally {
    killChrome(proc);
    try { fs.rmSync(dir, {recursive: true, force: true, maxRetries: 3}); } catch (_) { /* best effort */ }
  }
}

main().then(() => {
  process.stdout.write(JSON.stringify(results));
  process.exit(0);
}, e => {
  results.error = {message: String(e && e.stack || e)};
  process.stdout.write(JSON.stringify(results));
  process.exit(0);
});
