// markdown_browser.js — what a task's agent wrote, drawn as the Markdown it is
// (Task 20560), in a real browser against a real hub, and what it does there;
// markdown_browser_test.go judges it. How a text is read is markdown_test.go's.
//
//   * unfetched — where the script that draws it cannot be had, the text is on
//                 the page as it was written, and nothing is said to be wrong.
//   * details   — a task's description, summary, diagnosis, notes and output are
//                 drawn; the summary, which the hub cuts, to its cut end.
//   * hostile   — of a text made to run code or to load something, nothing runs,
//                 nothing is loaded, and no link goes where a link may not.
//   * long      — the end of an output too long to send whole stays text.
//   * plain     — "Plain text" shows every one of them as it was written, is
//                 remembered by the browser, and is not offered without a text.
//   * history   — a step of the event history is drawn when it is opened, stays
//                 so when the list is redrawn under it, and a press inside it
//                 follows a link or selects text without closing it.
//   * files     — a Markdown file is previewed as what it says, a log as it is.
//   * widths    — a wide table and a long line of code scroll by themselves on a
//                 phone, a tablet and a desktop, and the page never does.
//   * glasses   — the display-glasses page draws a task the same, in its own
//                 type, with nothing to follow and nothing wider than its
//                 column, and leaves it alone when a refresh brings no change.
//
// POST /__step has the hub record a step with the request's body for output and
// push it, as a run does.
//
// Usage: node markdown_browser.js <chrome-binary> <base-url>
// Prints one JSON document on stdout.

'use strict';

const {spawn} = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const CHROME = process.argv[2];
const BASE = process.argv[3];
const SHOTS = process.env.MARKDOWN_SCREENSHOT_DIR || '';

const sleep = ms => new Promise(r => setTimeout(r, ms));

// How long Chrome gets to report its DevTools port, in 50 ms polls: 90 s
// (Task 20372).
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloop-markdown-'));
  const proc = spawn(CHROME, [
    '--headless=new',
    '--remote-debugging-port=0',
    '--user-data-dir=' + dir,
    '--no-sandbox',
    '--disable-dev-shm-usage',
    '--disable-gpu',
    '--window-size=1280,900',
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
  await sleep(150);
  const r = await cdp.send('Page.captureScreenshot', {format: 'png', captureBeyondViewport: false});
  fs.writeFileSync(path.join(SHOTS, name + '.png'), Buffer.from(r.data, 'base64'));
}

// What the page asked for that is not the hub's, and what it threw.
const outside = [], exceptions = [];

function track(cdp) {
  cdp.on(m => {
    if (m.method === 'Network.requestWillBeSent') {
      const u = m.params.request.url;
      if (/^https?:/.test(u) && !u.startsWith(BASE)) outside.push(u);
    }
    if (m.method === 'Runtime.exceptionThrown') {
      const d = m.params.exceptionDetails || {};
      exceptions.push(((d.exception || {}).description || d.text || '').split('\n')[0]);
    }
  });
}

const SCRIPT = '*/assets/markdown.*.js';

async function boot(cdp, search) {
  await cdp.send('Page.navigate', {url: BASE + '/' + (search || '')});
  await waitFor(cdp, `typeof window.openTaskDetails === 'function' && sessionStorage.getItem('cloop_resume') === null`,
    'the dashboard to boot');
  // A task's details are drawn from the project's state once it is here.
  await waitFor(cdp, `(${text('#statProvider')}) !== '' && (${text('#statProvider')}) !== '—'`, 'the project');
}

// open shows task id's details, and waits for the last of what they are drawn
// from the details call with.
async function open(cdp, id) {
  await cdp.eval(`openTaskDetails(${id})`);
  await waitFor(cdp, `${text('#td-title')}.startsWith('Task #${id}:') && !!document.getElementById('td-repro-list')`, 'the details of task ' + id);
}
const close = cdp => cdp.eval(`closeTaskDetails()`);

// section finds what is under a heading of the details.
const section = title => `[...document.querySelectorAll('#td-body .td-section')].find(s =>
  ((s.querySelector('h3') || {}).textContent || '').startsWith(${q(title)}))`;
const under = title => `(${section(title)}).querySelector('[data-md], .td-pre')`;
const drawn = title => `(() => { const s = ${section(title)}; return !!s && !!s.querySelector('.md'); })()`;
const htmlOf = expr => `(${expr}).innerHTML`;
const switchIn = where => `document.querySelector(${q(where + ' .md-plain')})`;
const shown = expr => `(() => { const e = ${expr}; return !!e && e.getClientRects().length > 0; })()`;

const results = {};

async function main() {
  const {cdp, proc, dir} = await launchChrome();
  try {
    track(cdp);
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Network.enable');
    // Boot's last step removes this marker (18-shortcuts.js).
    await cdp.send('Page.addScriptToEvaluateOnNewDocument', {
      source: `try { sessionStorage.setItem('cloop_resume', '{"at":0}'); } catch (e) {}`,
    });

    // unfetched
    let refused = 0;
    const refuse = m => {
      if (m.method !== 'Fetch.requestPaused') return;
      refused++;
      cdp.send('Fetch.failRequest', {requestId: m.params.requestId, errorReason: 'Failed'}).catch(() => {});
    };
    cdp.on(refuse);
    await cdp.send('Fetch.enable', {patterns: [{urlPattern: SCRIPT}]});
    await boot(cdp);
    await open(cdp, 1);
    await waitFor(cdp, `performance.getEntriesByType('resource').some(e => e.name.includes('/assets/markdown.'))`, 'the script to be asked for');
    results.unfetched = {
      refused,
      drawn: await cdp.eval(`document.querySelectorAll('.md').length`),
      summary: await cdp.eval(`(${under('Execution summary')}).textContent`),
      banner: await cdp.eval(`!!document.getElementById('deferredFail')`),
      offered: await cdp.eval(`!!${switchIn('#td-modal')}`),
    };
    await cdp.send('Fetch.disable');
    await close(cdp);

    // details: the next task opened asks for the script again.
    await open(cdp, 1);
    await waitFor(cdp, drawn('Output log'), 'the output to be drawn');
    results.details = {
      description: await cdp.eval(htmlOf(under('Description'))),
      summary_end: await cdp.eval(`(() => { const e = ${under('Execution summary')}; const l = e.lastElementChild;
        return l.outerHTML.slice(-80); })()`),
      summary_marks: await cdp.eval(`(${under('Execution summary')}).textContent.includes('**')`),
      note: await cdp.eval(htmlOf(under('Annotations'))),
      headings: await cdp.eval(`[...(${under('Output log')}).querySelectorAll('h4, h5, h6')].map(h => h.tagName + ' ' + h.textContent)`),
      items: await cdp.eval(`(${under('Output log')}).querySelectorAll('li').length`),
      cells: await cdp.eval(`(${under('Output log')}).querySelectorAll('td').length`),
      code: await cdp.eval(`(${under('Output log')}).querySelector('pre code').textContent`),
      link: await cdp.eval(`(() => { const a = (${under('Output log')}).querySelector('a'); return [a.href, a.target, a.rel, a.title].join(' | '); })()`),
      // The text is the dashboard's own type now, and code a terminal's.
      fonts: await cdp.eval(`(() => { const f = e => getComputedStyle(e).fontFamily, log = ${under('Output log')};
        return {text: f(log.querySelector('p')) === f(document.body), code: /mono/i.test(f(log.querySelector('pre code')))}; })()`),
    };
    await shot(cdp, 'details');
    await cdp.eval(`(${section('Output log')}).scrollIntoView({block: 'start'})`);
    await shot(cdp, 'output');

    // plain
    const all = `[...document.querySelectorAll('#td-body [data-md]')].map(e => e.textContent)`;
    const plain = results.plain = {offered: await cdp.eval(shown(switchIn('#td-modal')))};
    await click(cdp, '#td-modal .md-plain');
    plain.texts = await cdp.eval(all);
    plain.drawn = await cdp.eval(`document.querySelectorAll('#td-body .md').length`);
    plain.pressed = await cdp.eval(`${switchIn('#td-modal')}.getAttribute('aria-pressed')`);
    await shot(cdp, 'plain');
    await close(cdp);
    await boot(cdp, '?tab=tasks');
    await open(cdp, 1);
    await waitFor(cdp, `!!${switchIn('#td-modal')}`, 'the switch after a reload');
    plain.kept = await cdp.eval(`document.querySelectorAll('#td-body .md').length === 0 && ${switchIn('#td-modal')}.getAttribute('aria-pressed') === 'true'`);
    await click(cdp, '#td-modal .md-plain');
    plain.back = await cdp.eval(`document.querySelectorAll('#td-body .md').length`);
    plain.stored = await cdp.eval(`localStorage.getItem('cloop_plain_text')`);
    await close(cdp);
    await open(cdp, 4); // has written nothing
    plain.without = await cdp.eval(shown(switchIn('#td-modal')));
    await close(cdp);

    // hostile
    await open(cdp, 2);
    await waitFor(cdp, `${drawn('Failure summary')} && ${drawn('AI failure diagnosis')} && ${drawn('Output log')}`, 'the hostile texts to be drawn');
    results.hostile = await cdp.eval(`(() => { const drawn = [...document.querySelectorAll('#td-body .md')], els = drawn.flatMap(d => [...d.querySelectorAll('*')]);
      return {ran: window.__pwned || '', texts: drawn.length, elements: els.length,
        tags: [...new Set(els.map(e => e.localName))].sort(),
        attributes: [...new Set(els.flatMap(e => e.getAttributeNames()))].sort(),
        links: [...new Set(els.filter(e => e.href).map(e => new URL(e.href).protocol))].sort(),
        shows: drawn.map(d => d.textContent).join(' ')}; })()`);
    // The pointer over all of it, and a press on each link's place, set off nothing either.
    await cdp.eval(`document.querySelectorAll('#td-body .md *').forEach(e => ['mouseover', 'mouseenter', 'focus'].forEach(t => e.dispatchEvent(new Event(t, {bubbles: true}))))`);
    results.hostile.ran_later = await cdp.eval(`window.__pwned || ''`);
    await close(cdp);

    // long
    await open(cdp, 3);
    results.long = await cdp.eval(`(() => { const e = ${under('Output log')};
      return {drawn: e.classList.contains('md'), marked: 'md' in e.dataset, start: e.textContent.slice(0, 12), end: e.textContent.trimEnd().slice(-22)}; })()`);
    await close(cdp);

    // history
    const history = results.history = {};
    await cdp.eval(`switchTab('overview')`);
    const row = key => `document.querySelector('#stepList .step-item[data-idx="${key}"]')`;
    await waitFor(cdp, `!!${row('s1')}`, 'the steps');
    history.closed = await cdp.eval(`document.querySelectorAll('#stepList .md').length`);
    history.unoffered = await cdp.eval(shown(`document.querySelector('.section-title .md-plain')`));
    await click(cdp, '#stepList .step-item[data-idx="s0"] .step-header');
    await waitFor(cdp, `!!${row('s0')}.querySelector('.md strong')`, 'the opened step to be drawn');
    history.offered = await cdp.eval(shown(`document.querySelector('.section-title .md-plain')`));
    history.terminal = await cdp.eval(`getComputedStyle(${row('s0')}.querySelector('.step-output')).backgroundColor === getComputedStyle(document.body).backgroundColor`);
    // The feed shortens this one; opened, it is read whole.
    await click(cdp, '#stepList .step-item[data-idx="s1"] .step-header');
    await waitFor(cdp, `[...${row('s1')}.querySelectorAll('.md strong')].some(e => e.textContent === 'the very end')`, 'the long step whole');
    // The list is redrawn for every row that comes.
    await fetch(BASE + '/__step', {method: 'POST', body: 'one **more** step'});
    await waitFor(cdp, `!!${row('s2')}`, 'the new step');
    history.still = await cdp.eval(`[${row('s0')}, ${row('s1')}].every(r => r.classList.contains('expanded') && !!r.querySelector('.md strong'))`);
    // A press inside an open row: on a link, and on the text beside it.
    await cdp.eval(`window.__followed = []; window.addEventListener('click', e => {
      const a = e.target.closest && e.target.closest('a[href]');
      window.__followed.push(!!a && !e.defaultPrevented); if (a) e.preventDefault(); })`);
    await click(cdp, '#stepList .step-item[data-idx="s0"] .md a');
    history.followed = await cdp.eval(`window.__followed.join()`);
    await click(cdp, '#stepList .step-item[data-idx="s0"] .md strong');
    history.open = await cdp.eval(`${row('s0')}.classList.contains('expanded')`);
    await shot(cdp, 'history');
    await click(cdp, '.section-title .md-plain');
    history.plain = await cdp.eval(`${row('s0')}.querySelector('.step-output').textContent`);
    await click(cdp, '.section-title .md-plain');
    await click(cdp, '#stepList .step-item[data-idx="s0"] .step-header');
    history.closes = await cdp.eval(`!${row('s0')}.classList.contains('expanded')`);

    // files
    await open(cdp, 1);
    await waitFor(cdp, `document.querySelectorAll('#td-files .td-file').length === 2`, 'the attachments');
    const file = name => `[...document.querySelectorAll('#td-files .td-file')].find(f => f.textContent.includes(${q(name)}))`;
    for (const name of ['report.md', 'bench.log']) await cdp.eval(`${file(name)}.querySelector('[data-act="preview"]').click()`);
    await waitFor(cdp, `!!${file('report.md')}.querySelector('.md h4') && !!${file('bench.log')}.querySelector('.td-pre')`, 'the previews');
    results.files = {
      report: await cdp.eval(`${file('report.md')}.querySelector('.td-pre').innerHTML`),
      log: await cdp.eval(`(() => { const e = ${file('bench.log')}.querySelector('.td-pre'); return e.localName + ' ' + e.innerHTML; })()`),
    };
    await shot(cdp, 'files');
    await close(cdp);

    // widths
    results.widths = {};
    for (const w of [320, 360, 768, 1280]) {
      await cdp.send('Emulation.setDeviceMetricsOverride', {width: w, height: w < 700 ? 780 : 900, deviceScaleFactor: 1, mobile: w < 700});
      await open(cdp, 1);
      await waitFor(cdp, drawn('Output log'), 'the output at ' + w);
      results.widths[w] = await cdp.eval(`(() => { const over = e => e.scrollWidth - e.clientWidth, log = ${under('Output log')}, body = document.getElementById('td-body');
        const r = log.getBoundingClientRect(), last = e => Math.round(Math.max(0, ...[...e.querySelectorAll('*')].filter(x => !x.closest('pre, .md-table') || x.matches('pre, .md-table'))
          .map(x => x.getBoundingClientRect().right - r.right)));
        const close = document.querySelector('#td-modal .td-close').getBoundingClientRect(), s = document.querySelector('#td-modal .md-plain').getBoundingClientRect();
        return {page: document.documentElement.scrollWidth - innerWidth, body: over(body), log: over(log), beyond: last(log),
          table: over(log.querySelector('.md-table')), code: over(log.querySelector('pre')),
          header: s.width > 0 && s.right <= close.left + 1 && close.right <= innerWidth}; })()`);
      await cdp.eval(`(${section('Output log')}).scrollIntoView({block: 'start'})`);
      await shot(cdp, 'output-' + w);
      await close(cdp);
    }

    // glasses
    await cdp.send('Emulation.setDeviceMetricsOverride', {width: 600, height: 600, deviceScaleFactor: 1, mobile: true});
    await cdp.send('Fetch.enable', {patterns: [{urlPattern: SCRIPT}]});
    await cdp.send('Page.navigate', {url: BASE + '/glasses'});
    const press = (sel, what) => cdp.eval(`[...document.querySelectorAll(${q(sel)})].find(e => e.textContent.includes(${q(what)})).click()`);
    await waitFor(cdp, `document.querySelectorAll('#list .row').length === 1`, 'the project on the glasses');
    await press('#list .row', '');
    await waitFor(cdp, `[...document.querySelectorAll('#filters .chip')].some(c => /all/i.test(c.textContent))`, 'the filters');
    await cdp.eval(`[...document.querySelectorAll('#filters .chip')].find(c => /all/i.test(c.textContent)).click()`);
    await waitFor(cdp, `[...document.querySelectorAll('#list .row')].some(r => r.textContent.includes('Retry budget'))`, 'the tasks on the glasses');
    const before = refused;
    await press('#list .row', 'Retry budget');
    const body = i => `document.querySelectorAll('#list .detail .body')[${i}]`; // Executor, Description, Result
    await waitFor(cdp, `!!${body(2)} && ${body(2)}.textContent !== ''`, 'the task on the glasses');
    while (refused === before) await sleep(25);
    const glasses = results.glasses = {unfetched: await cdp.eval(`${body(1)}.textContent`)};
    await cdp.send('Fetch.disable');
    // A refresh asks for the script again.
    const refresh = async () => { await cdp.eval(`document.getElementById('reload').click()`);
      await waitFor(cdp, `!document.getElementById('reload').classList.contains('busy')`, 'the refresh'); };
    await waitFor(cdp, `(document.getElementById('reload').click(), document.querySelectorAll('.detail .md').length === 2)`, 'the task drawn on the glasses');
    Object.assign(glasses, await cdp.eval(`(() => { const d = document.querySelector('.detail'), r = ${body(2)};
      r.firstChild.__kept = 1;
      const wide = e => Math.max(0, e.scrollWidth - e.clientWidth);
      return {description: ${body(1)}.innerHTML, links: d.querySelectorAll('a').length, items: r.querySelectorAll('li').length,
        size: getComputedStyle(r.querySelector('p')).fontSize === getComputedStyle(document.body).fontSize,
        wide: Math.max(wide(document.documentElement), ...[r, ...r.querySelectorAll('pre, .md-table')].map(wide))}; })()`));
    await shot(cdp, 'glasses');
    await refresh();
    await refresh();
    glasses.kept = await cdp.eval(`${body(2)}.firstChild.__kept === 1`);

    results.outside = outside;
    results.exceptions = exceptions;
  } finally {
    killChrome(proc);
    try { fs.rmSync(dir, {recursive: true, force: true, maxRetries: 10, retryDelay: 100}); } catch (_) { /* best effort */ }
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
