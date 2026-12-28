// thinking_browser.js — drives what a project that exposes its agent's thinking
// shows, in a real browser (Task 20559), and reports what it saw;
// thinking_browser_test.go judges it.
//
//   * plain    — before the option is on, the run's output is the text it was,
//                and the view is not fetched.
//   * live     — pressing the Expose Thinking badge draws it: thoughts, answers,
//                tool calls and the run's own lines apart, pieces of one thought
//                put together, a sub-agent under its name, and nothing of what a
//                model wrote as markup. "Thinking only" leaves the thoughts. What
//                an agent thinks and says is drawn as the Markdown it is (Task
//                20560) while it comes, a mark whose end is to come included.
//   * row      — the running task's row says what its agent does now, and for how
//                long once that is a while.
//   * details  — the details of the running task show that task's alone, and go on
//                as it happens; those of another task have no such section.
//   * reload   — a page opened in the middle of a run shows what came before.
//   * widths   — nothing runs out of the page on a phone, a tablet or a desktop.
//   * long     — the oldest lines go, the newest stay, and it follows the end
//                until the reader scrolls up.
//
// The run is a stand-in the test server follows as it follows every run;
// POST /__say has it print the request's body.
//
// Usage: node thinking_browser.js <chrome-binary> <base-url>
// Prints one JSON document on stdout.

'use strict';

const {spawn} = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const CHROME = process.argv[2];
const BASE = process.argv[3];
const SHOT = process.env.THINKING_SCREENSHOT_DIR || '';
const WAIT_MS = 30000;
const sleep = ms => new Promise(r => setTimeout(r, ms));

// How long Chrome gets to report its DevTools port, in 50 ms polls: 90 s.
// A cold start on a CI runner that is also running three race-instrumented
// test binaries has taken longer than the 30 s this used to allow (Task 20372).
const CHROME_START_POLLS = 1800;

class CDP {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.exceptions = [];
    ws.addEventListener('message', ev => {
      const msg = JSON.parse(ev.data);
      if (msg.method === 'Runtime.exceptionThrown') {
        const d = msg.params.exceptionDetails || {};
        this.exceptions.push(((d.exception || {}).description || d.text || '').split('\n')[0]);
      }
      if (msg.id === undefined) return;
      const p = this.pending.get(msg.id);
      if (!p) return;
      this.pending.delete(msg.id);
      // Cleared on reply: an armed 20 s timer keeps node alive after the
      // last command (Task 20356).
      clearTimeout(p.timer);
      msg.error ? p.reject(new Error(msg.error.message)) : p.resolve(msg.result);
    });
  }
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
    const r = await this.send('Runtime.evaluate', {expression: expr, awaitPromise: true, returnByValue: true});
    if (r.exceptionDetails) {
      throw new Error('eval failed: ' + JSON.stringify(r.exceptionDetails.exception || r.exceptionDetails));
    }
    return r.result.value;
  }
  async clickAt(x, y) {
    const base = {x, y, button: 'left', clickCount: 1};
    await this.send('Input.dispatchMouseEvent', Object.assign({type: 'mousePressed'}, base));
    await this.send('Input.dispatchMouseEvent', Object.assign({type: 'mouseReleased'}, base));
    await sleep(15);
  }
}

async function launchChrome() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloop-thinking-'));
  const proc = spawn(CHROME, [
    '--headless=new', '--remote-debugging-port=0', '--user-data-dir=' + dir,
    // Runs as root on the dev box and unprivileged in CI; the profile is a
    // throwaway loading only a local httptest server.
    '--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu', '--window-size=1280,900', 'about:blank',
  ], {stdio: ['ignore', 'ignore', 'pipe']});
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
    const res = await fetch('http://127.0.0.1:' + port + '/json/list', {signal: AbortSignal.timeout(15000)});
    const page = (await res.json()).find(t => t.type === 'page');
    if (!page) throw new Error('no page target');
    const ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((ok, bad) => {
      setTimeout(() => bad(new Error('cdp connect timed out')), 15000).unref();
      ws.addEventListener('open', ok, {once: true});
      ws.addEventListener('error', () => bad(new Error('CDP socket failed')), {once: true});
    });
    return {cdp: new CDP(ws), proc, dir};
  } catch (e) {
    try { proc.kill('SIGKILL'); } catch (_) { /* already gone */ }
    throw e;
  }
}

async function waitFor(cdp, expr) {
  const deadline = Date.now() + WAIT_MS;
  for (;;) {
    try {
      if (await cdp.eval(expr)) return true;
    } catch (e) { /* navigating or not yet defined */ }
    if (Date.now() > deadline) return false;
    await sleep(50);
  }
}

// say has the run print text, and waits until the page has the last of it.
async function say(cdp, text) {
  const r = await fetch(BASE + '/__say', {method: 'POST', body: text});
  if (!r.ok) throw new Error('/__say answered ' + r.status);
  // Without its marks, which are drawn and not shown.
  const last = text.trimEnd().split('\n').pop().split(' ').pop().replace(/[*`]/g, '');
  if (!await waitFor(cdp, `document.getElementById('liveOutputBox').textContent.includes(${JSON.stringify(last)})`)) {
    throw new Error('the page never showed ' + JSON.stringify(last));
  }
}

async function shot(cdp, name, sel) {
  if (!SHOT) return;
  if (sel) await cdp.eval(`(document.querySelector(${JSON.stringify(sel)}) || document.body).scrollIntoView({block: 'center'})`);
  await sleep(150);
  const r = await cdp.send('Page.captureScreenshot', {format: 'png', captureBeyondViewport: false});
  fs.writeFileSync(path.join(SHOT, name + '.png'), Buffer.from(r.data, 'base64'));
}

// click presses the middle of the element the expression finds, as a person
// would, so one that is covered fails here.
async function click(cdp, expr) {
  const box = await cdp.eval(`(() => { const e = ${expr}; if (!e) return null;
    e.scrollIntoView({block: 'center'}); const r = e.getBoundingClientRect();
    return {x: r.left + r.width / 2, y: r.top + r.height / 2}; })()`);
  if (!box) throw new Error('nothing to click at ' + expr);
  await cdp.clickAt(box.x, box.y);
}

async function width(cdp, w) {
  await cdp.send('Emulation.setDeviceMetricsOverride', {width: w, height: 900, deviceScaleFactor: 1, mobile: w < 700});
  await sleep(150);
}

async function boot(cdp) {
  await cdp.send('Page.navigate', {url: BASE + '/'});
  const provider = `(document.getElementById('statProvider') || {}).textContent || ''`;
  return await waitFor(cdp, `(${provider}) !== '' && (${provider}) !== '—'`) &&
    // The output of a run already going arrives with the page's stream.
    await waitFor(cdp, `document.getElementById('liveOutputBox').textContent.includes('━━━ Task 1/2')`);
}

// blocks is what is on screen in sel, as [class, head, tool, text]: the text a
// node of its own, or for what is thought and said the paragraphs drawn of it.
const blocks = sel => `[...document.querySelectorAll('${sel} .tv')].map(e => {
  const q = s => (e.querySelector(s) || {}).textContent || '', md = e.querySelector(':scope > .md');
  return [e.className.replace('tv tv-', ''), q('.tv-head'), q('b'), md ? [...md.children].map(p => p.textContent).join('\\n\\n') :
    [...e.childNodes].filter(n => n.nodeType === 3).map(n => n.data).join('')]; })`;
const fetched = `performance.getEntriesByType('resource').some(r => /\\/thinking\\.[0-9a-f]+\\.js/.test(r.name))`;
const badge = `[...document.querySelectorAll('#activeOptionsGrid button')].find(b => b.dataset.arg === 'expose_thinking')`;
const toggle = `document.querySelector('#liveOutputWrap .tv-toggle')`;
const row = id => `document.querySelector('#taskListFull .task-item[data-task-id="${id}"] .tv-now')`;
const overflow = `Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - window.innerWidth`;

const results = {widths: {}};

async function main() {
  const {cdp, proc, dir} = await launchChrome();
  try {
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await width(cdp, 1280);

    // plain
    const plain = results.plain = {};
    await say2('━━━ Task 1/2: Add the option ━━━\n  💭#1 thought before it was asked for\n');
    plain.booted = await boot(cdp);
    plain.text = await cdp.eval(`document.getElementById('liveOutputBox').textContent`);
    plain.fetched = await cdp.eval(fetched);
    plain.badge = await cdp.eval(`(${badge}).className`);

    // live
    const live = results.live = {};
    await click(cdp, badge);
    live.drawn = await waitFor(cdp, `!!document.querySelector('#liveOutputBox .tv-think .md')`);
    live.fetched = await cdp.eval(fetched);
    live.badge = await cdp.eval(`(${badge}).className`);
    await say(cdp, '  💭#1 The loader rejects unknown keys, \n  💭#1 so the field has to be added.\n  💭#1 \n  💭#1 Then the te\u200b\n  💭#1 sts.\n');
    await say(cdp, '  🔧#1 Read pkg/config/config.go\n  💭#1‹find callers› They are in cmd.\n  ✗#1 Bash Exit code 1: no such file\n  ⏳#1 The API is overloaded; attempt 2 of 10\n');
    await say(cdp, '  💬#1 The field is <b>there</b>.<img src=x onerror="window.__pwned=1">\n  💭#2‹<img src=x onerror="window.__pwned=1">› of another task\nthe run says\nsomething itself\n');
    live.blocks = await cdp.eval(blocks('#liveOutputBox'));
    live.markup = await cdp.eval(`document.querySelectorAll('#liveOutputBox img, #liveOutputBox .tv b b').length + (window.__pwned ? 100 : 0)`);
    live.cursor = await cdp.eval(`(() => { const c = document.querySelectorAll('#liveOutputBox .live-cursor');
      return c.length === 1 && getComputedStyle(c[0]).display !== 'none'; })()`);
    await shot(cdp, 'live-output', '#liveOutputWrap');
    await click(cdp, toggle);
    live.only = await cdp.eval(`[...document.querySelectorAll('#liveOutputBox .tv')].filter(e => getComputedStyle(e).display !== 'none').map(e => e.className)`);
    live.pressed = await cdp.eval(`(${toggle}).getAttribute('aria-pressed')`);
    await shot(cdp, 'thinking-only', '#liveOutputWrap');
    await click(cdp, toggle);
    live.all = await cdp.eval(`[...document.querySelectorAll('#liveOutputBox .tv')].every(e => getComputedStyle(e).display !== 'none')`);

    // Two at once, and one that comes back to its thought after a while.
    await say(cdp, '  💭#1‹a› The first \n  💭#1‹b› The second \n  💭#1‹a› goes on, \n  💭#1‹b› as well.\n  💭#1‹a› to its end.\n');
    live.together = await cdp.eval(blocks('#liveOutputBox') + '.slice(-2)');
    await say(cdp, '  🔧#2 Read 1\n  🔧#2 Read 2\n  🔧#2 Read 3\n  🔧#2 Read 4\n  🔧#2 Read 5\n  🔧#2 Read 6\n  💭#1‹a› Later.\n');
    live.later = await cdp.eval(blocks('#liveOutputBox') + '.slice(-1)');

    // An answer in Markdown, in the middle of a mark and after it.
    const answer = `[...document.querySelectorAll('#liveOutputBox .tv-say')].pop()`;
    await say(cdp, '  💬#1‹writer› The **loader** reads `config.go`:\n  💬#1‹writer› - one **thing \n');
    live.open = await cdp.eval(`${answer}.querySelector('.md').innerHTML`);
    await say(cdp, '  💬#1‹writer› more** and\n  💬#1‹writer› - another\n');
    live.closed = await cdp.eval(`${answer}.querySelector('.md').innerHTML`);
    live.level = await cdp.eval(`Math.abs(${answer}.querySelector('.tv-head').getBoundingClientRect().top - ${answer}.querySelector('strong').getBoundingClientRect().top) < 8`);
    await shot(cdp, 'live-answer', '#liveOutputWrap');

    // row
    const r = results.row = {};
    await cdp.eval(`switchTab('tasks')`);
    await say(cdp, '  🔧#1 Bash go test ./pkg/config/ -run TestLoad\n');
    r.shown = await waitFor(cdp, `!!${row(1)} && ${row(1)}.textContent.includes('TestLoad')`);
    r.text = await cdp.eval(`${row(1)}.textContent`);
    r.other = await cdp.eval(`!!${row(2)}`);
    await cdp.eval(`(() => { const real = Date.now; Date.now = () => real() + 72000; })()`);
    r.waits = await waitFor(cdp, `/for 1m \\d+s$/.test(${row(1)}.textContent)`);
    await shot(cdp, 'task-row', '#taskListFull');
    await say(cdp, '  💭#1 That passes. Next is the sentence the thought has got to, which is the one to show.\n');
    r.sentence = await cdp.eval(`${row(1)}.textContent`);
    await say(cdp, '  💭#1 Now **the loader** in `config.go` is read again, \n');
    r.unmarked = await cdp.eval(`${row(1)}.textContent`);

    // details
    const d = results.details = {};
    await cdp.eval(`openTaskDetails(1)`);
    d.opened = await waitFor(cdp, `!!document.querySelector('#td-think .tv-task .tv')`);
    d.before = await cdp.eval(blocks('#td-think') + `.filter(b => !/ ([ab]|writer)$/.test(b[1]))`);
    await say(cdp, '  🔧#1 Edit pkg/config/config.go\n  🔧#2 Read not-of-this-task.md\n  💬#1 Done, \n  💬#1 all of it.\n');
    d.after = await cdp.eval(blocks('#td-think') + '.slice(-2)');
    d.text = await cdp.eval(`document.getElementById('td-think').textContent`);
    await shot(cdp, 'task-details', '#td-think');
    await cdp.eval(`openTaskDetails(2)`);
    d.other_opened = await waitFor(cdp, `document.getElementById('td-title').textContent.startsWith('Task #2') && !!document.getElementById('td-repro-list')`);
    d.other = await cdp.eval(`!!document.getElementById('td-think')`);
    await cdp.eval(`closeTaskDetails()`);

    // reload
    const again = results.reload = {};
    again.booted = await boot(cdp);
    again.drawn = await waitFor(cdp, `document.querySelectorAll('#liveOutputBox .tv-think .md').length > 2`);
    again.first = await cdp.eval(blocks('#liveOutputBox') + '.slice(0, 2)');
    again.last = await cdp.eval(blocks('#liveOutputBox') + '.slice(-1)');

    // widths
    await say(cdp, '  🔧#1 Bash ' + 'x'.repeat(600) + '\n  💭#1 ' + 'y'.repeat(300) + '\n');
    for (const w of [360, 768, 1280]) {
      await width(cdp, w);
      const at = results.widths[w] = {};
      await cdp.eval(`switchTab('overview')`);
      at.overview = await cdp.eval(overflow);
      at.box = await cdp.eval(`(() => { const b = document.getElementById('liveOutputBox'); return b.scrollWidth - b.clientWidth; })()`);
      await shot(cdp, 'overview-' + w, '#liveOutputWrap');
      await cdp.eval(`switchTab('tasks')`);
      await waitFor(cdp, `!!${row(1)}`);
      at.tasks = await cdp.eval(overflow);
      at.row = await cdp.eval(`(() => { const n = ${row(1)}.getBoundingClientRect(), b = ${row(1)}.closest('.task-item').getBoundingClientRect();
        return Math.round(Math.max(n.right - b.right, b.left - n.left)); })()`);
      at.lines = await cdp.eval(`Math.round(${row(1)}.getBoundingClientRect().height)`);
      await shot(cdp, 'tasks-' + w, '#taskListFull');
      await cdp.eval(`openTaskDetails(1)`);
      await waitFor(cdp, `!!document.querySelector('#td-think .tv-task .tv')`);
      at.details = await cdp.eval(`(() => { const l = document.querySelector('#td-think .tv-task');
        return Math.max(${overflow}, l.scrollWidth - l.clientWidth); })()`);
      await shot(cdp, 'details-' + w, '#td-think');
      await cdp.eval(`closeTaskDetails()`);
    }

    // long
    const long = results.long = {};
    const many = [];
    for (let i = 0; i < 700; i++) many.push(i % 2 ? '  🔧#1 Read file-' + i : 'line ' + i);
    await say(cdp, many.join('\n') + '\nthe very last\n'); // written while another tab is open
    await cdp.eval(`switchTab('overview')`);
    const box = `document.getElementById('liveOutputBox')`;
    long.blocks = await cdp.eval(`document.querySelectorAll('#liveOutputBox .tv').length`);
    long.oldest = await cdp.eval(`${box}.textContent.includes('line 0\\n') || ${box}.textContent.includes('file-101')`);
    long.follows = await cdp.eval(`${box}.scrollHeight - ${box}.scrollTop - ${box}.clientHeight < 5`);
    await cdp.eval(`${box}.scrollTop = 0`);
    await sleep(100);
    await say(cdp, 'written while the reader looks at the top\n');
    long.stays = await cdp.eval(`${box}.scrollTop < 5`);

    // over: the task's row says what its agent does no longer than it does it
    await cdp.eval(`switchTab('tasks')`);
    await cdp.eval(`toggleCompletedTasks()`); // or a finished task has no row at all
    const over = results.over = {before: await waitFor(cdp, `!!${row(1)}`)};
    await fetch(BASE + '/__done', {method: 'POST'});
    over.gone = await waitFor(cdp, `!!document.querySelector('#taskListFull .task-item.done[data-task-id="1"]') && !${row(1)}`);
    await cdp.eval(`switchTab('overview')`);

    // off: the badge says so at once, before the hub has stored it
    await click(cdp, badge);
    results.off = {
      badge: await waitFor(cdp, `(${badge}).className.split(' ').includes('off')`),
      stored: await waitFor(cdp, `fetch('/api/state').then(r => r.json()).then(st => !st.expose_thinking)`),
    };

    results.exceptions = cdp.exceptions;
    process.stdout.write(JSON.stringify(results, null, 2));
  } finally {
    try { cdp.ws.close(); } catch (e) { /* already closed */ }
    try { proc.kill('SIGKILL'); } catch (e) { /* already gone */ }
    if (proc.exitCode === null && proc.signalCode === null) {
      await new Promise(r => { proc.once('exit', r); setTimeout(r, 5000).unref(); });
    }
    try {
      fs.rmSync(dir, {recursive: true, force: true, maxRetries: 10, retryDelay: 100});
    } catch (e) { /* best effort */ }
  }
}

// say2 has the run print before any page is open.
async function say2(text) {
  const r = await fetch(BASE + '/__say', {method: 'POST', body: text});
  if (!r.ok) throw new Error('/__say answered ' + r.status);
}

main().then(() => process.exit(0), err => {
  process.stdout.write(JSON.stringify({error: {message: String(err && err.stack || err)}, results}, null, 2));
  process.exit(1);
});
