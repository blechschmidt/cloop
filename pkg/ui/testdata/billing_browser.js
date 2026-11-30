// billing_browser.js — the Billing tab in a real browser (Task 20530).
//
// What only a browser shows:
//
//   * that a customer's plain member is offered no Billing tab and never
//     fetches its script, and a customer's administrator is offered their own
//     customer's Billing view and nothing of another customer's;
//   * that a hub administrator's Customers view lists every customer, opens a
//     customer's Billing view, and takes the hub's pushes: a change of spend
//     redraws the figures with no read of the overview or the summary, and a
//     page left alone asks the hub nothing — nothing is polled;
//   * that the dialog that makes a customer — its budget and markup with it —
//     changes what the hub holds, and the new customer arrives by push;
//   * that a customer's administrator's view fits a 360 px phone, and its
//     export downloads the period's ledger as CSV.
//
// Sessions come from the Go test; the control server records spend and
// reports what the hub holds.
//
// Usage: node billing_browser.js <chrome> <hub-url> <control-url> <acme-id>
// with BILLING_COOKIES='{"root":"…","ada":"…","mo":"…"}' in the environment,
// and BILLING_SHOTS=<dir> to keep screenshots. Prints one JSON document.

'use strict';

const {spawn} = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const CHROME = process.argv[2];
const BASE = process.argv[3];
const CONTROL = process.argv[4];
const ACME = process.argv[5];
const COOKIES = JSON.parse(process.env.BILLING_COOKIES || '{}');
const SHOTS = process.env.BILLING_SHOTS || '';

const sleep = ms => new Promise(r => setTimeout(r, ms));
const CHROME_START_POLLS = 1800;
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
    const r = await this.send('Runtime.evaluate', {expression: expr, awaitPromise: true, returnByValue: true});
    if (r.exceptionDetails) {
      throw new Error('eval failed: ' + JSON.stringify(r.exceptionDetails.exception || r.exceptionDetails));
    }
    return r.result.value;
  }
}

function killChrome(proc) {
  try { process.kill(-proc.pid, 'SIGKILL'); } catch (_) {
    try { proc.kill('SIGKILL'); } catch (_) { /* already gone */ }
  }
}

async function launchChrome() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloop-billing-'));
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
    if (!port) throw new Error('chrome never reported a debugging port: ' + stderr);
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

async function evalSafe(cdp, expr) {
  try { return await cdp.eval(expr); } catch (_) { return undefined; }
}

async function waitFor(cdp, expr, what, detail) {
  const deadline = Date.now() + WAIT_MS;
  for (;;) {
    if (await evalSafe(cdp, expr)) return;
    if (Date.now() > deadline) {
      const seen = detail ? await evalSafe(cdp, detail) : undefined;
      throw new Error('timed out waiting for ' + what + (seen !== undefined ? ' — the page shows: ' + JSON.stringify(seen) : ''));
    }
    await sleep(50);
  }
}

async function ctl(method, p) {
  const r = await fetch(CONTROL + p, {method, signal: AbortSignal.timeout(15000)});
  if (!r.ok) throw new Error(method + ' ' + p + ' = ' + r.status + ' ' + await r.text());
  return r.json();
}

// click waits for the element to be laid out and on top, then clicks its
// centre; a press that the page moved away from is aimed and made again
// (see humangate_browser.js, whose guard this is).
async function click(cdp, sel) {
  const deadline = Date.now() + WAIT_MS;
  let why = '';
  for (let i = 0; i === 0 || Date.now() < deadline; i++) {
    if (i) await sleep(50);
    const pt = await evalSafe(cdp, `(() => {
      const e = document.querySelector(${JSON.stringify(sel)});
      if (!e) return null;
      e.scrollIntoView({block: 'center'});
      const r = e.getBoundingClientRect();
      if (!r.width || !r.height) return null;
      return {x: r.left + r.width / 2, y: r.top + r.height / 2};
    })()`);
    if (!pt) { why = 'nothing clickable at ' + sel; continue; }
    const armed = await evalSafe(cdp, `(() => {
      const e = document.elementFromPoint(${pt.x}, ${pt.y});
      const want = document.querySelector(${JSON.stringify(sel)});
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
    if (!armed) { why = sel + ' is covered'; continue; }
    for (const type of ['mousePressed', 'mouseReleased']) {
      await cdp.send('Input.dispatchMouseEvent', {type, x: pt.x, y: pt.y, button: 'left', clickCount: 1});
    }
    const seen = (await evalSafe(cdp, `window.__pressSeen()`)) || {};
    if (seen.click === true) return;
    why = 'click' in seen ? sel + ' moved between the aim and the press' : 'a press on ' + sel + ' brought no click';
  }
  throw new Error(why);
}

async function type(cdp, sel, text) {
  await click(cdp, sel);
  await cdp.eval(`document.querySelector(${JSON.stringify(sel)}).value = ''`);
  await cdp.send('Input.insertText', {text});
}

async function setCookie(cdp, who) {
  await cdp.send('Page.navigate', {url: 'about:blank'});
  await waitFor(cdp, `location.href === 'about:blank'`, 'the previous page to unload');
  await cdp.send('Network.clearBrowserCookies');
  const ok = await cdp.send('Network.setCookie', {name: 'cloop_session', value: COOKIES[who], url: BASE, httpOnly: true});
  if (!ok || ok.success === false) throw new Error('could not set ' + who + "'s session cookie");
}

async function shot(cdp, sel, name) {
  if (!SHOTS) return;
  const r = await cdp.eval(`(() => {
    const e = document.querySelector(${JSON.stringify(sel)});
    if (!e) return null;
    window.scrollTo(0, 0);
    const b = e.getBoundingClientRect();
    return {x: Math.max(0, b.left - 8), y: Math.max(0, b.top - 8 + window.scrollY), width: Math.min(b.width + 16, window.innerWidth), height: b.height + 16};
  })()`);
  if (!r) return;
  const img = await cdp.send('Page.captureScreenshot', {format: 'png', captureBeyondViewport: true,
    clip: {x: r.x, y: r.y, width: r.width, height: r.height, scale: 1}});
  fs.writeFileSync(path.join(SHOTS, name + '.png'), Buffer.from(img.data, 'base64'));
}


// requests made since mark, as paths, that ask the hub something (/api/…).
// The error reporter's own are not the page's reads: it asks once, five
// seconds after a page loads, whether the hub wants its trail
// (errboundary.js), at a moment the driver does not choose.
function apiSince(reqs, mark) {
  return reqs.slice(mark).filter(u => u.startsWith('/api/') && !u.startsWith('/api/telemetry/'));
}

async function setViewport(cdp, width, height, scale, mobile) {
  await cdp.send('Emulation.setDeviceMetricsOverride', {width, height, deviceScaleFactor: scale, mobile});
}

// boot signs who in and opens the dashboard at address; boot is over when
// resumeView has removed the stale marker the driver seeds.
async function boot(cdp, who, address) {
  await setCookie(cdp, who);
  await evalSafe(cdp, 'window.__old = true');
  await cdp.send('Page.navigate', {url: BASE + address});
  await waitFor(cdp, `!window.__old && typeof window.switchTab === 'function' &&
    sessionStorage.getItem('cloop_resume') === null`, who + "'s dashboard to finish booting",
    `({href: location.href, resume: sessionStorage.getItem('cloop_resume')})`);
}

const text = sel => `((document.querySelector(${JSON.stringify(sel)}) || {}).innerText || '')`;

async function main() {
  const {cdp, proc, dir} = await launchChrome();
  const out = {};
  const dialogs = [];
  const thrown = [];
  const reqs = [];
  cdp.on(msg => {
    if (msg.method === 'Runtime.exceptionThrown') {
      const d = msg.params.exceptionDetails || {};
      thrown.push((d.exception && d.exception.description) || d.text || 'exception');
    }
    if (msg.method === 'Network.requestWillBeSent') {
      const u = msg.params.request.url;
      if (u.startsWith(BASE)) reqs.push(u.slice(BASE.length));
    }
  });
  cdp.on(msg => {
    if (msg.method !== 'Page.javascriptDialogOpening') return;
    dialogs.push(msg.params.type + ': ' + msg.params.message);
    cdp.send('Page.handleJavaScriptDialog', {accept: true}).catch(() => {});
  });
  try {
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Network.enable');
    await cdp.send('Page.addScriptToEvaluateOnNewDocument', {
      source: `try { if (location.pathname === '/') sessionStorage.setItem('cloop_resume', '{"at":0}'); } catch (e) {}`});
    await setViewport(cdp, 1280, 900, 1, false);

    // ── acme's plain member: no tab, no script ──
    let mark = reqs.length;
    await boot(cdp, 'mo', '/');
    await waitFor(cdp, `document.getElementById('userChip') && document.getElementById('userChip').style.display === 'flex'`,
      "the member's /api/me to have answered");
    out.member = {
      tab: await cdp.eval(`getComputedStyle(document.getElementById('tbtn-billing')).display`),
      menu: await cdp.eval(`getComputedStyle(document.getElementById('mtbtn-billing')).display`),
      scripts: reqs.slice(mark).filter(u => u.includes('/billing.')).length,
    };

    // ── the hub administrator's Customers view ──
    mark = reqs.length;
    await boot(cdp, 'root', '/?tab=billing');
    await waitFor(cdp, `${text('#billRoot .bill-table')}.includes('Acme') && ${text('#billRoot .bill-table')}.includes('Bolt')`,
      'the Customers view', text('#tab-billing'));
    out.hub = {
      tab: await cdp.eval(`getComputedStyle(document.getElementById('tbtn-billing')).display`),
      overview_reads: reqs.slice(mark).filter(u => u.startsWith('/api/billing/overview')).length,
      text: await cdp.eval(text('#billRoot')),
    };
    await shot(cdp, '#billRoot', 'customers-desktop');
    // A change of acme's spend reaches the page by push: the row's total
    // moves, and the page reads neither the overview nor a summary.
    mark = reqs.length;
    let spent = await ctl('POST', '/spend');
    await waitFor(cdp, `${text('#billRoot .bill-table')}.includes(${JSON.stringify(spent.total)})`, 'the pushed total ' + spent.total,
      text('#billRoot .bill-table'));
    out.hub.push_reads = apiSince(reqs, mark);
    // Left alone, the page asks the hub nothing.
    mark = reqs.length;
    await sleep(4000);
    out.hub.idle_reads = apiSince(reqs, mark);

    // ── acme's Billing view, from its row ──
    await click(cdp, `#billRoot [data-act="pick"][data-arg="${ACME}"]`);
    await waitFor(cdp, `${text('#billUsage')}.includes('aks-cloopacme-1-vmss000000') && !!document.querySelector('#billUsage .bill-svg')`,
      "acme's Billing view", text('#billRoot'));
    out.view = {text: await cdp.eval(text('#billRoot')), edit: await cdp.eval(`!!document.querySelector('#billRoot [data-act="edit"]')`)};
    await shot(cdp, '#billRoot', 'acme-desktop');
    mark = reqs.length;
    spent = await ctl('POST', '/spend');
    await waitFor(cdp, `${text('#billSummary')}.includes(${JSON.stringify(spent.total)})`, 'the pushed month ' + spent.total,
      text('#billSummary'));
    // The period reaches today, so its figures are read once more after a
    // burst of pushes; the month itself is not.
    await sleep(2500);
    out.view.push_reads = apiSince(reqs, mark);
    out.view.usage_after = await cdp.eval(text('#billUsage'));

    // ── a new customer, with its budget and markup, in one dialog ──
    await click(cdp, '#billRoot [data-act="back"]');
    await waitFor(cdp, `!!document.querySelector('#billRoot [data-act="newCustomer"]')`, 'the Customers view again');
    await click(cdp, '#billRoot [data-act="newCustomer"]');
    await waitFor(cdp, `window.isOverlayOpen('pool-overlay') && getComputedStyle(document.getElementById('pcName')).display !== 'none'
      && document.getElementById('pcName').getClientRects().length > 0`, "the new customer's fields");
    await type(cdp, '#pcName', 'Initech Corp');
    await type(cdp, '#pcTotal', '500');
    await type(cdp, '#pcMarkup', '7.5');
    await click(cdp, '#poolMake');
    out.slug = await cdp.eval(`document.getElementById('pcSlug').value`);
    mark = reqs.length;
    await click(cdp, '#poolSubmitBtn');
    await waitFor(cdp, `!window.isOverlayOpen('pool-overlay')`, 'the dialog to close after its steps',
      `({steps: ${text('#poolSteps')}, error: ${text('#poolError')}})`);
    await waitFor(cdp, `${text('#billRoot .bill-table')}.includes('Initech Corp')`, 'the new customer to arrive by push',
      text('#billRoot .bill-table'));
    out.created = {reads: apiSince(reqs, mark), state: await ctl('GET', '/state')};

    // ── acme's administrator, on a phone ──
    await setViewport(cdp, 360, 780, 3, true);
    mark = reqs.length;
    await boot(cdp, 'ada', '/?tab=billing');
    await waitFor(cdp, `${text('#billUsage')}.includes('aks-cloopacme-1-vmss000000')`, "ada's Billing view", text('#tab-billing'));
    out.admin = {
      text: await cdp.eval(text('#tab-billing')),
      back: await cdp.eval(`!!document.querySelector('#billRoot [data-act="back"]')`),
      edit: await cdp.eval(`!!document.querySelector('#billRoot [data-act="edit"]')`),
      overview_reads: reqs.slice(mark).filter(u => u.startsWith('/api/billing/overview')).length,
      overflow_px: await cdp.eval(`document.documentElement.scrollWidth - document.documentElement.clientWidth`),
      width: await cdp.eval('window.innerWidth'),
    };
    await shot(cdp, '#billRoot', 'acme-phone');
    // The export hands the browser the CSV it downloaded.
    await cdp.eval(`(() => { window.__blobs = []; const make = URL.createObjectURL;
      URL.createObjectURL = b => { window.__blobs.push(b); return make.call(URL, b); }; return true; })()`);
    await click(cdp, '#billRoot [data-act="exportCSV"]');
    await waitFor(cdp, 'window.__blobs.length > 0', 'the export to download');
    out.admin.csv = await cdp.eval(`window.__blobs[0].text()`);

    // ── what ada administers changes under the open page ──
    // Made bolt's administrator too: bolt is offered, read once.
    mark = reqs.length;
    await ctl('POST', '/member?customer=bolt&role=customer.admin');
    await waitFor(cdp, `[...document.querySelectorAll('#billMine option')].some(o => o.textContent.includes('Bolt'))`,
      'bolt to be offered', text('#billRoot'));
    out.moved = {grant_reads: apiSince(reqs, mark)};
    // No longer acme's: the page puts acme away and shows bolt, unasked.
    mark = reqs.length;
    await ctl('POST', '/member?customer=acme&role=customer.member');
    await waitFor(cdp, `!document.querySelector('#billMine') && ${text('#billRoot')}.includes('Bolt') &&
      !${text('#billRoot')}.includes('aks-cloopacme')`, "ada's view to move to bolt", text('#billRoot'));
    out.moved.demote_reads = apiSince(reqs, mark);
    out.moved.text = await cdp.eval(text('#tab-billing'));
    out.dialogs = dialogs;
    out.thrown = thrown.slice(0, 10);
    process.stdout.write(JSON.stringify(out, null, 2));
  } catch (e) {
    out.error = {message: String(e && e.message || e)};
    out.dialogs = dialogs;
    out.thrown = thrown.slice(0, 10);
    out.debug = await evalSafe(cdp, `({location: location.href,
      active: [...document.querySelectorAll('.tab-panel.active')].map(p => p.id),
      billing: ((document.getElementById('tab-billing') || {}).innerText || '').slice(0, 600)})`);
    process.stdout.write(JSON.stringify(out, null, 2));
  } finally {
    try { cdp.ws.close(); } catch (e) { /* already closed */ }
    killChrome(proc);
    if (proc.exitCode === null && proc.signalCode === null) {
      await new Promise(r => { proc.once('exit', r); setTimeout(r, 5000).unref(); });
    }
    try { fs.rmSync(dir, {recursive: true, force: true, maxRetries: 10, retryDelay: 100}); } catch (e) { /* best effort */ }
  }
}

main().then(() => process.exit(0), err => {
  process.stdout.write(JSON.stringify({error: {message: String(err && err.message || err)}}, null, 2));
  process.exit(0);
});
