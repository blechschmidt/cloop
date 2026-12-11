// egress_browser.js — proxy-only credentials in a real browser against a real
// hub (Task 20542).
//
// What only a browser shows:
//
//   * that choosing "Injected by egress proxy" in Store a secret swaps the
//     payload box for a form per scheme, and that each scheme's fields make
//     the document the hub takes — the request is recorded in the page;
//   * that "Fetch keys" reads an SSH server's keys through the hub, that only
//     a key the person ticked is used, and that it lands in known_hosts;
//   * that the form keeps no value once stored or closed;
//   * that the stored credential's row shows a fingerprint and when it last
//     changed, and the Overview's Egress proxy section binds and unbinds it;
//   * that the section and the bind dialog fit a 360px phone.
//
// Usage: node egress_browser.js <chrome-binary> <base-url> <fixture-json> [screenshot-dir]
// Prints one JSON document on stdout.

'use strict';

const {spawn} = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const CHROME = process.argv[2];
const BASE = process.argv[3];
const FIX = JSON.parse(process.argv[4]);
const SHOTS = process.argv[5] || '';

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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloop-egress-'));
  const proc = spawn(CHROME, [
    '--headless=new', '--remote-debugging-port=0', '--user-data-dir=' + dir, '--no-sandbox',
    '--disable-dev-shm-usage', '--disable-gpu', '--window-size=1400,1000', 'about:blank',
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
    const list = await (await fetch('http://127.0.0.1:' + port + '/json/list', {signal: AbortSignal.timeout(15000)})).json();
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

const q = s => JSON.stringify(s);
const text = sel => `((document.querySelector(${q(sel)}) || {}).textContent || '')`;
const visible = sel => `(() => { const e = document.querySelector(${q(sel)});
  return !!e && e.getClientRects().length > 0; })()`;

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

// click as humangate_browser.js does it: aimed at the element's centre, with a
// guard that swallows a press the page moved off the element, re-aimed.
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

// set types a value the way a person's input would land: the value, then the
// input and change events the page listens to.
async function set(cdp, sel, value) {
  const r = await cdp.eval(`(() => { const e = document.querySelector(${q(sel)});
    if (!e) return 'no element ' + ${q(sel)};
    e.value = ${q(value)};
    e.dispatchEvent(new Event('input', {bubbles: true}));
    e.dispatchEvent(new Event('change', {bubbles: true}));
    return 'ok'; })()`);
  if (r !== 'ok') throw new Error(r);
}

async function shot(cdp, name) {
  if (!SHOTS) return;
  const r = await cdp.send('Page.captureScreenshot', {format: 'png'});
  fs.writeFileSync(path.join(SHOTS, name + '.png'), Buffer.from(r.data, 'base64'));
}

const toastHas = s => `(document.getElementById('toast').textContent || '').indexOf(${q(s)}) !== -1`;

const results = {stored: {}};

async function boot(cdp) {
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  await cdp.send('Page.addScriptToEvaluateOnNewDocument', {
    source: `try { sessionStorage.setItem('cloop_resume', '{"at":0}'); } catch (e) {}`,
  });
  // A confirm() is answered yes: Unbind asks one.
  cdp.on(msg => {
    if (msg.method === 'Page.javascriptDialogOpening') {
      cdp.send('Page.handleJavaScriptDialog', {accept: true}).catch(() => {});
    }
  });
  await cdp.send('Page.navigate', {url: BASE + '/'});
  await waitFor(cdp, `typeof window.switchTab === 'function' && sessionStorage.getItem('cloop_resume') === null`,
    'the dashboard to boot');
  // Every Store secret request's body, as the page sends it.
  await cdp.eval(`(() => {
    window.addEventListener('error', e => { window.__lastErr = String(e.message) + ' @' + e.lineno; });
    window.addEventListener('unhandledrejection', e => { window.__lastErr = String(e.reason && e.reason.stack || e.reason); });
    window.__posted = [];
    const f = window.fetch;
    window.fetch = function (url, opts) {
      if (opts && opts.method === 'POST' && String(url).indexOf('/api/secrets') === 0) window.__posted.push(opts.body);
      return f.apply(this, arguments);
    };
  })()`);
}

async function openStore(cdp) {
  await cdp.eval(`window.switchTab('secrets')`);
  await waitFor(cdp, visible('#tab-secrets [data-act="openSecretModal"]'), 'the Store secret button');
  await click(cdp, '#tab-secrets [data-act="openSecretModal"]');
  await waitFor(cdp, visible('#secretName'), 'the Store a secret dialog');
}

// store fills in and stores one proxy-only credential: c.fields is [selector,
// value] pairs typed after the scheme is chosen, c.pairs header rows.
async function store(cdp, c) {
  await openStore(cdp);
  await set(cdp, '#secretName', c.name);
  await set(cdp, '#secretKind', 'egress_credential');
  await waitFor(cdp, visible('#ecScheme'), 'the proxy-only credential form');
  const payloadHidden = await cdp.eval(`!(${visible('#secretPayload')})`);
  await set(cdp, '#ecScheme', c.scheme);
  for (const [sel, value] of c.fields || []) {
    await waitFor(cdp, `!!document.querySelector(${q(sel)})`, sel);
    if (value === true) await click(cdp, sel); else await set(cdp, sel, value);
  }
  for (let i = 0; i < (c.pairs || []).length; i++) {
    if (i) await click(cdp, '#ecFields [data-ec="addPair"]');
    const [name, value] = c.pairs[i];
    await set(cdp, `#ecPairs .ec-pair:nth-child(${i + 1}) [data-ec-pair="name"]`, name);
    await set(cdp, `#ecPairs .ec-pair:nth-child(${i + 1}) [data-ec-pair="value"]`, value);
  }
  const out = {payload_hidden: payloadHidden};
  if (c.fetch) {
    await set(cdp, '#ecFetchHost', c.fetch.host);
    await set(cdp, '#ecFetchPort', String(c.fetch.port));
    await click(cdp, '#ecFetchBtn');
    await waitFor(cdp, `!!document.querySelector('[data-ec-key]')`, 'the fetched keys', text('#ecFetched'));
    out.fingerprints = await cdp.eval(`Array.from(document.querySelectorAll('#ecFetched .ec-fp')).map(e => e.textContent)`);
    out.use_disabled_before = await cdp.eval(`document.getElementById('ecUseKeys').disabled`);
    await click(cdp, '#ecFetched [data-ec-key="0"]');
    await click(cdp, '#ecUseKeys');
    out.known_hosts = await cdp.eval(`document.getElementById('ecKnownHosts').value`);
    await shot(cdp, 'egress-fetched');
  }
  await shot(cdp, 'egress-form-' + c.scheme);
  const before = await cdp.eval(`window.__posted.length`);
  await click(cdp, '#secretSubmitBtn');
  await waitFor(cdp, toastHas('Stored'), 'the store toast', `document.getElementById('toast').textContent + ' | ' + ${text('#secretError')}`);
  out.body = await cdp.eval(`window.__posted[${before}]`);
  results.stored[c.name] = out;
}

async function main() {
  const {cdp, proc, dir} = await launchChrome();
  try {
    await boot(cdp);
    for (const c of FIX.cases) await store(cdp, c);

    // The form holds nothing once stored: opened again, every field is
    // empty and the scheme is back to its first.
    await openStore(cdp);
    await set(cdp, '#secretKind', 'egress_credential');
    await waitFor(cdp, visible('#ecScheme'), 'the form again');
    results.reopened = await cdp.eval(`({scheme: document.getElementById('ecScheme').value,
      filled: Array.from(document.querySelectorAll('#secretEgressBox input, #secretEgressBox textarea'))
        .filter(i => i.type !== 'checkbox' && i.type !== 'radio' && i.id !== 'ecFetchPort' && i.value).map(i => i.id || i.name)})`);
    await click(cdp, '#secret-overlay [data-act="closeSecretModal"]');

    // The list: a fingerprint and when it last changed, never a value.
    await waitFor(cdp, `${text('#secSecretsBody')}.indexOf(${q(FIX.bindName)}) !== -1`, 'the stored credential listed',
      `${text('#secSecretsBody')} + ' | empty: ' + ${text('#secSecretsEmpty')} + ' | ' + ${text('#toast')} + ' | ' + (window.__lastErr || '')`);
    results.list_row = await cdp.eval(`(() => { const r = Array.from(document.querySelectorAll('#secSecretsBody tr'))
      .find(tr => tr.textContent.indexOf(${q(FIX.bindName)}) !== -1); return r ? r.textContent : ''; })()`);
    results.list_html = await cdp.eval(`document.getElementById('secSecretsBody').innerHTML`);
    await shot(cdp, 'egress-list');

    // The Overview's section: bind the bearer credential, then unbind it.
    await cdp.eval(`window.switchTab('overview')`);
    await waitFor(cdp, visible('#egressBindBtn'), 'the Egress proxy section', text('#egressSection'));
    await click(cdp, '#egressBindBtn');
    await waitFor(cdp, visible('#egBindSecret'), 'the bind dialog');
    const picked = await cdp.eval(`(() => { const s = document.getElementById('egBindSecret');
      const o = Array.from(s.options).find(x => x.value && x.textContent.indexOf(${q(FIX.bindName)}) === 0);
      if (!o) return false; s.value = o.value; s.dispatchEvent(new Event('change', {bubbles: true})); return true; })()`);
    if (!picked) throw new Error('the bind dialog offers no ' + FIX.bindName);
    await set(cdp, '#egBindDests [data-egd="url"]', FIX.bindURL);
    await set(cdp, '#egBindDests [data-egd="methods"]', 'get, post');
    await shot(cdp, 'egress-bind');
    await click(cdp, '#egBindSubmit');
    await waitFor(cdp, `${text('#egressBindings')}.indexOf(${q(FIX.bindName)}) !== -1`, 'the binding in the section',
      text('#egBindError') + ` + ' | ' + ` + text('#toast'));
    // The project_egress push can draw the binding before the POST's answer
    // closes the dialog (it did under -race in CI): wait for the close.
    results.bind_closed = await waitFor(cdp, `!(${visible('#egBindSubmit')})`, 'the bind dialog to close',
      text('#egBindError')).then(() => true, () => false);
    results.section = await cdp.eval(text('#egressSection'));
    await shot(cdp, 'egress-section');

    // A 360px phone: the section and the bind dialog fit the screen.
    await cdp.send('Emulation.setDeviceMetricsOverride', {width: 360, height: 780, deviceScaleFactor: 3, mobile: true});
    await waitFor(cdp, `window.innerWidth === 360`, 'the phone width');
    await waitFor(cdp, visible('#egressBindings'), 'the section at 360px');
    results.phone = await cdp.eval(`(() => {
      const sec = document.getElementById('egressSection').getBoundingClientRect();
      return {scroll: document.documentElement.scrollWidth, inner: window.innerWidth, right: Math.round(sec.right)};
    })()`);
    // Below the sticky header, which would cover the section's title.
    await cdp.eval(`(() => { document.getElementById('egressSection').scrollIntoView({block: 'start'});
      window.scrollBy(0, -document.querySelector('header').getBoundingClientRect().height - 8); })()`);
    await shot(cdp, 'egress-section-360');
    await click(cdp, '#egressBindBtn');
    await waitFor(cdp, visible('#egBindSubmit'), 'the bind dialog at 360px');
    results.phone_dialog = await cdp.eval(`(() => {
      const box = document.querySelector('#egress-bind-overlay > div').getBoundingClientRect();
      return {left: Math.round(box.left), right: Math.round(box.right), inner: window.innerWidth};
    })()`);
    await shot(cdp, 'egress-bind-360');
    await click(cdp, '#egress-bind-overlay [data-eg="closeBind"]');
    await cdp.send('Emulation.clearDeviceMetricsOverride');
    await waitFor(cdp, `window.innerWidth > 360`, 'the desktop width');

    // Unbind: the row goes.
    await click(cdp, '#egressBindings [data-eg="unbind"]');
    await waitFor(cdp, `${text('#egressBindings')}.indexOf(${q(FIX.bindName)}) === -1`, 'the binding to go',
      text('#toast'));
    results.after_unbind = await cdp.eval(text('#egressBindings'));
  } finally {
    killChrome(proc);
    try { fs.rmSync(dir, {recursive: true, force: true, maxRetries: 5}); } catch (_) { /* best effort */ }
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
