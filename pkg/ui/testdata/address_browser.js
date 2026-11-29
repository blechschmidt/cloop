// address_browser.js — the dashboard's addresses in a real browser, against a
// real hub (Task 20534).
//
// The address bar names the view on screen: /?project=<path>&tab=<name>
// &task=<id>. What only a browser shows: that clicking around writes it, one
// history entry per press; that the browser's own Back and Forward entries
// walk the views and the address with them; that a reload and a fresh page
// opened from a copied address land on the same view; that a task's details
// are an entry that Escape undoes; and that Back closes a dialog the view it
// leaves had open. testdata/deeplink_scenarios.js holds the logic in the Node
// shim; this holds the browser's half of the contract — real history entries,
// real popstate, real reloads.
//
// Usage: node address_browser.js <chrome-binary> <base-url> <config.json>
// config: {beta: {path, name, task}, gamma: {path, name, task}}
// Prints one JSON document on stdout: {step: {...}, ...}.

'use strict';

const {spawn} = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const CHROME = process.argv[2];
const BASE = process.argv[3];
const CONFIG = JSON.parse(fs.readFileSync(process.argv[4], 'utf8'));

const sleep = ms => new Promise(r => setTimeout(r, ms));

// How long Chrome gets to report its DevTools port, in 50 ms polls: 90 s.
const CHROME_START_POLLS = 1800;

// How long to keep looking for a state the page should reach; never a pause a
// healthy run sits out. Under a loaded -race run a hub round trip takes seconds.
const WAIT_MS = 30000;

// A minimal CDP client, as in humangate_browser.js.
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloop-address-'));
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
    return {cdp: new CDP(ws), proc, dir, port};
  } catch (e) {
    killChrome(proc);
    throw e;
  }
}

// ── helpers ─────────────────────────────────────────────────────────────────

const q = s => JSON.stringify(s);

// waitFor polls a page expression until it is truthy. On a timeout it reports
// what the page was showing instead.
async function waitFor(cdp, expr, what) {
  const deadline = Date.now() + WAIT_MS;
  for (;;) {
    let v = false;
    try { v = await cdp.eval(expr); } catch (e) { /* navigating */ }
    if (v) return v;
    if (Date.now() >= deadline) {
      let said = '';
      try { said = ' — the page shows: ' + JSON.stringify(await cdp.eval(VIEW)); } catch (e) { /* gone */ }
      throw new Error('timed out waiting for ' + what + said);
    }
    await sleep(25);
  }
}

// click is humangate_browser.js's: it aims at the element's centre once it is
// laid out and on top, arms a guard that swallows a press landing anywhere
// else (the presence bar can push the tab down between the aim and the press),
// and aims again until the element itself got the click.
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
        if (!ev.isTrusted) return;
        seen[ev.type] = ev.target === want || want.contains(ev.target);
        if (!seen[ev.type]) { ev.preventDefault(); ev.stopImmediatePropagation(); }
      };
      types.forEach(t => window.addEventListener(t, guard, true));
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
    const seen = await cdp.eval(`window.__pressSeen()`);
    if (seen.click === true) return;
    why = 'click' in seen ? sel + ' moved between the aim and the press' : 'a press on ' + sel + ' brought no click';
  }
  throw new Error(why);
}

async function key(cdp, k, code, vk) {
  for (const type of ['keyDown', 'keyUp']) {
    await cdp.send('Input.dispatchKeyEvent', {type, key: k, code, windowsVirtualKeyCode: vk});
  }
}

// What is on screen, and what the address and the history say.
const VIEW = `(() => {
  const open = id => !!window.isOverlayOpen && window.isOverlayOpen(id);
  const active = document.querySelector('.tab-panel.active');
  return {
    address: decodeURIComponent(location.pathname + location.search),
    raw_address: location.pathname + location.search,
    entries: history.length,
    tab: active ? active.id.replace(/^tab-/, '') : '',
    in_project: document.body.classList.contains('in-project'),
    project: (document.getElementById('projSelectorLabel') || {}).textContent || '',
    details: open('td-overlay'),
    details_text: open('td-overlay') ? (document.getElementById('td-title') || {}).textContent || '' : '',
    edit: open('modal-overlay'),
    toast: (document.getElementById('toast') || {}).textContent || '',
  };
})()`;

// The project list's entry for a configured project: its index, for the
// card the page draws.
const indexOf = p => `(window._lastProjectsData.projects || []).findIndex(x => x.path === ${q(p.path)})`;
const tasksShow = p => `(document.getElementById('taskListFull') || {}).textContent.indexOf(${q(p.task)}) !== -1`;
const booted = `typeof window.switchTab === 'function' && sessionStorage.getItem('cloop_resume') === null`;
const onTab = (tab, p) => `(() => { const v = ${VIEW}; return v.tab === ${q(tab)} &&
  ${p ? `v.project === ${q(p.name)}` : `!v.in_project`}; })()`;

// load opens a page of its own at pathAndQuery, as a pasted address does.
async function load(cdp, pathAndQuery) {
  await cdp.send('Page.navigate', {url: BASE + pathAndQuery});
  await waitFor(cdp, booted, 'the dashboard to boot at ' + pathAndQuery);
}

// back and forward press the browser's own buttons: they move along the
// session history's entries, as Alt+Left and Alt+Right do.
async function go(cdp, by) {
  const h = await cdp.send('Page.getNavigationHistory');
  const to = h.entries[h.currentIndex + by];
  if (!to) throw new Error('no history entry ' + by + ' from ' + h.currentIndex);
  await cdp.send('Page.navigateToHistoryEntry', {entryId: to.id});
}

const results = {};
const errors = [];

// pages lists the browser's open tabs, by address.
async function pages(port) {
  const list = await (await fetch('http://127.0.0.1:' + port + '/json/list', {signal: AbortSignal.timeout(15000)})).json();
  return list.filter(t => t.type === 'page').map(t => t.url);
}

// ctrlClick presses sel's centre with Ctrl held, as a person opening a link
// in a new tab does.
async function ctrlClick(cdp, sel) {
  const pt = await cdp.eval(`(() => {
    const e = document.querySelector(${q(sel)});
    e.scrollIntoView({block: 'center'});
    const r = e.getBoundingClientRect();
    return {x: r.left + r.width / 2, y: r.top + r.height / 2};
  })()`);
  for (const type of ['mousePressed', 'mouseReleased']) {
    await cdp.send('Input.dispatchMouseEvent', {type, x: pt.x, y: pt.y, button: 'left', clickCount: 1, modifiers: 2});
  }
}

async function main() {
  const {cdp, proc, dir, port} = await launchChrome();
  const beta = CONFIG.beta, gamma = CONFIG.gamma;
  const step = async (name, fn) => {
    await fn();
    results[name] = await cdp.eval(VIEW);
  };
  try {
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    cdp.on(msg => {
      if (msg.method === 'Runtime.exceptionThrown') {
        errors.push(String((msg.params.exceptionDetails.exception || {}).description || msg.params.exceptionDetails.text));
      }
      if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') {
        errors.push((msg.params.args || []).map(a => a.value || a.description || '').join(' '));
      }
    });
    // Boot's last step, resumeView, removes this stale marker: its absence says
    // boot is done choosing a view.
    await cdp.send('Page.addScriptToEvaluateOnNewDocument', {
      source: `try { sessionStorage.setItem('cloop_resume', '{"at":0}'); } catch (e) {}`,
    });

    // ── Moving around writes the address ──
    await step('landing', () => load(cdp, '/'));
    // A project's name on its card is a link to it: Ctrl+click opens it in a
    // tab of its own and leaves this one where it is.
    await waitFor(cdp, `${indexOf(beta)} >= 0 && !!document.querySelector('#projList .proj-card[data-arg="' + ${indexOf(beta)} + '"]')`, 'beta\'s card');
    const card = `#projList .proj-card[data-arg="${await cdp.eval(indexOf(beta))}"] .proj-name`;
    results.card_link = await cdp.eval(`document.querySelector(${q(card)}).href`);
    const tabsBefore = (await pages(port)).length;
    await ctrlClick(cdp, card);
    const deadline = Date.now() + WAIT_MS;
    let opened = [];
    while (Date.now() < deadline) {
      opened = await pages(port);
      if (opened.length > tabsBefore && opened.some(u => u.indexOf('?project=') !== -1)) break;
      await sleep(50);
    }
    results.ctrl_click = Object.assign(await cdp.eval(VIEW), {tabs: opened});

    // A plain click opens it here, in place: no page load.
    await step('open beta', async () => {
      await cdp.eval(`window.__samePage = true`);
      await click(cdp, card);
      await waitFor(cdp, onTab('overview', beta), 'beta\'s Overview');
    });
    results['open beta'].same_page = await cdp.eval(`window.__samePage === true`);
    await step('tasks', async () => {
      await click(cdp, '#tbtn-tasks');
      await waitFor(cdp, `${onTab('tasks', beta)} && ${tasksShow(beta)}`, 'beta\'s Tasks');
    });
    await step('details', async () => {
      await click(cdp, '#taskListFull .task-item[data-task-id="1"] .task-title');
      await waitFor(cdp, `(${VIEW}).details_text.indexOf(${q(beta.task)}) !== -1`, 'the task\'s details');
    });
    await step('escape', async () => {
      await key(cdp, 'Escape', 'Escape', 27);
      await waitFor(cdp, `!(${VIEW}).details && location.search.indexOf('task=') === -1`, 'the details to close');
    });
    await step('settings', async () => {
      await click(cdp, '#tbtn-settings');
      await waitFor(cdp, onTab('settings', beta), 'Settings');
    });

    // ── The browser's Back and Forward walk the views ──
    await step('back 1', async () => {
      await go(cdp, -1);
      await waitFor(cdp, `${onTab('tasks', beta)} && ${tasksShow(beta)}`, 'Back to beta\'s Tasks');
    });
    await step('back 2', async () => {
      await go(cdp, -1);
      await waitFor(cdp, onTab('overview', beta), 'Back to beta\'s Overview');
    });
    await step('back 3', async () => {
      await go(cdp, -1);
      await waitFor(cdp, onTab('projects', null), 'Back to the list');
    });
    await step('forward 1', async () => {
      await go(cdp, 1);
      await waitFor(cdp, onTab('overview', beta), 'Forward to beta\'s Overview');
    });
    await step('forward 2', async () => {
      await go(cdp, 1);
      await waitFor(cdp, `${onTab('tasks', beta)} && ${tasksShow(beta)}`, 'Forward to beta\'s Tasks');
    });

    // ── A reload stays where it was ──
    await step('reload', async () => {
      await cdp.send('Page.reload');
      await waitFor(cdp, booted, 'the reloaded dashboard to boot');
      await waitFor(cdp, `${onTab('tasks', beta)} && ${tasksShow(beta)}`, 'beta\'s Tasks after the reload');
    });

    // ── Back with a dialog open ──
    await step('edit open', async () => {
      await click(cdp, '#taskListFull .task-item[data-task-id="1"] .act.edit');
      await waitFor(cdp, `(${VIEW}).edit`, 'the edit dialog');
    });
    await step('back over the dialog', async () => {
      await go(cdp, -1);
      await waitFor(cdp, `!(${VIEW}).edit && ${onTab('overview', beta)}`, 'Back to close the dialog with the view');
    });

    // ── Addresses opened as pages of their own ──
    await step('task link', async () => {
      await load(cdp, '/?project=' + encodeURIComponent(gamma.path) + '&tab=tasks&task=1');
      await waitFor(cdp, `(${VIEW}).details_text.indexOf(${q(gamma.task)}) !== -1`, 'gamma\'s task\'s details');
    });
    await step('task link closed', async () => {
      await key(cdp, 'Escape', 'Escape', 27);
      await waitFor(cdp, `!(${VIEW}).details && location.search.indexOf('task=') === -1`, 'the details to close');
    });
    await step('unknown project', async () => {
      await load(cdp, '/?project=/nowhere/at/all&tab=tasks');
      await waitFor(cdp, `${onTab('projects', null)} && (${VIEW}).toast.indexOf('not in your list') !== -1`, 'the list, and why');
    });
    await step('unknown tab', async () => {
      await load(cdp, '/?project=' + encodeURIComponent(beta.path) + '&tab=no-such-tab');
      await waitFor(cdp, onTab('overview', beta), 'beta\'s Overview');
    });
  } finally {
    killChrome(proc);
    try { fs.rmSync(dir, {recursive: true, force: true, maxRetries: 3}); } catch (_) { /* best effort */ }
  }
}

main().then(() => {
  results.errors = errors;
  process.stdout.write(JSON.stringify(results));
  process.exit(0);
}, e => {
  results.errors = errors;
  results.error = {message: String(e && e.stack || e)};
  process.stdout.write(JSON.stringify(results));
  process.exit(0);
});
