// customers_browser.js — Settings → Customer and the invitation page, in a
// real browser (Task 20523).
//
// What only a browser shows:
//
//   * that a customer's administrator's Settings fetches the section's
//     script (deferred/customers.js) when it opens and not before, and a
//     customer member's never does;
//   * that the section lists the customer's own people, teams and roles and
//     nothing of another customer's, and that its controls — create a team,
//     put somebody on it, share the customer's project with it, invite an
//     address — change what the hub holds;
//   * that it fits a 360 px phone and a desktop window, with nothing wider
//     than the screen and every control reachable;
//   * that the invitation's link opens a page that takes its token out of
//     the address bar and lets the invited person join with one press.
//
// Sessions come from the Go test, which signed everybody in through the fake
// identity provider before Chrome started; the driver installs cookies only.
// The control server reports what the hub holds.
//
// Usage: node customers_browser.js <chrome> <hub-url> <control-url> <project-path>
// with CUSTOMERS_COOKIES='{"ada":"…","mo":"…","nia":"…"}' in the environment,
// and CUSTOMERS_SHOTS=<dir> to keep screenshots. Prints one JSON document.

'use strict';

const {spawn} = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const CHROME = process.argv[2];
const BASE = process.argv[3];
const CONTROL = process.argv[4];
const PROJECT = process.argv[5];
const COOKIES = JSON.parse(process.env.CUSTOMERS_COOKIES || '{}');
const SHOTS = process.env.CUSTOMERS_SHOTS || '';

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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloop-customers-'));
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

// openSettings signs who in and opens Settings by its address; boot is over
// when resumeView has removed the stale marker the driver seeds.
async function openSettings(cdp, who) {
  await setCookie(cdp, who);
  await evalSafe(cdp, 'window.__old = true');
  await cdp.send('Page.navigate', {url: BASE + '/?tab=settings'});
  await waitFor(cdp, `!window.__old && typeof window.switchTab === 'function' &&
    sessionStorage.getItem('cloop_resume') === null`, who + "'s dashboard to finish booting",
    `({old: !!window.__old, switchTab: typeof window.switchTab, resume: sessionStorage.getItem('cloop_resume'), href: location.href})`);
  await cdp.eval(`window.switchTab('settings')`);
  await waitFor(cdp, `(() => { const s = document.getElementById('tab-settings');
    return !!s && s.classList.contains('active') && !!document.getElementById('teamsSection'); })()`, 'the Settings tab');
}

const SECTION_READY = `(() => {
  const s = document.getElementById('customerSection');
  return !!s && s.getClientRects().length > 0 && document.querySelectorAll('#cuPeople .cu-person').length > 0 &&
    document.querySelectorAll('#cuTeams .cu-team').length > 0 && !!document.querySelector('#cuInvitations');
})()`;

// fit measures how the section and the page sit in the window: nothing wider
// than the screen, and every control inside it on screen and on top where it
// is drawn.
const FIT = `(() => {
  const de = document.documentElement;
  const sec = document.getElementById('customerSection');
  const vw = window.innerWidth;
  const wide = [];
  sec.querySelectorAll('*').forEach(e => {
    const r = e.getBoundingClientRect();
    if (r.width && (r.right > vw + 1 || r.left < -1)) wide.push((e.id || e.tagName.toLowerCase()) + ' ' + Math.round(r.left) + '..' + Math.round(r.right));
  });
  const controls = [...sec.querySelectorAll('button, input, select')].filter(e => e.getClientRects().length);
  const hidden = [];
  controls.forEach(e => {
    e.scrollIntoView({block: 'center'});
    const r = e.getBoundingClientRect();
    const at = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
    if (!(at === e || e.contains(at))) hidden.push(e.id || e.getAttribute('data-cu') || e.getAttribute('aria-label') || e.tagName);
  });
  return {width: vw, overflow_px: de.scrollWidth - de.clientWidth, outside: wide.slice(0, 8), controls: controls.length,
    covered: hidden.slice(0, 8)};
})()`;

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

const SCRIPTS = `[...document.querySelectorAll('script[src*="/assets/customers."]')].length`;

async function main() {
  const {cdp, proc, dir} = await launchChrome();
  const out = {};
  const dialogs = [];
  const thrown = [];
  cdp.on(msg => {
    if (msg.method === 'Runtime.exceptionThrown') {
      const d = msg.params.exceptionDetails || {};
      thrown.push((d.exception && d.exception.description) || d.text || 'exception');
    }
  });
  cdp.on(msg => {
    if (msg.method !== 'Page.javascriptDialogOpening') return;
    const p = msg.params;
    dialogs.push(p.type + ': ' + p.message);
    cdp.send('Page.handleJavaScriptDialog', {accept: true,
      promptText: p.type === 'prompt' ? 'Operations team' : undefined}).catch(() => {});
  });
  try {
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Network.enable');
    await cdp.send('Page.addScriptToEvaluateOnNewDocument', {
      source: `try { if (location.pathname === '/') sessionStorage.setItem('cloop_resume', '{"at":0}'); } catch (e) {}`});

    // ── a customer member: no section, no script ──
    await openSettings(cdp, 'mo');
    // Settings asks the hub which customers its person keeps; once that has
    // answered, one more round trip of the page's own lets the handler that
    // decides run before the page is read.
    await waitFor(cdp, `performance.getEntriesByType('resource').some(e => e.name.indexOf('/api/customers') !== -1)`,
      "the member's Settings to ask for the customers");
    await cdp.eval(`fetch('/api/me', {credentials: 'same-origin'}).then(r => r.text()).then(() => true)`);
    out.member = await cdp.eval(`({
      section_shown: document.getElementById('customerSection').getClientRects().length > 0,
      scripts: ${SCRIPTS},
    })`);

    // ── acme's administrator, on a desktop and on a phone ──
    for (const view of [{name: 'desktop', width: 1280, height: 900, dpr: 1, mobile: false},
      {name: 'phone', width: 360, height: 780, dpr: 3, mobile: true}]) {
      await cdp.send('Emulation.setDeviceMetricsOverride', {width: view.width, height: view.height,
        deviceScaleFactor: view.dpr, mobile: view.mobile});
      await openSettings(cdp, 'ada');
      await waitFor(cdp, SECTION_READY, 'the Customer section', `(document.getElementById('customerBody') || {}).innerText`);
      // Settings was opened twice, by its address and by openSettings, and each
      // time draws the section anew: empty first, until its people arrive. So
      // what it lists is read in the same look that finds it filled.
      await waitFor(cdp, `(window.__lists = !(${SECTION_READY}) ? null : {
        badge: document.getElementById('customerBadge').textContent,
        people: [...document.querySelectorAll('#cuPeople .cu-person')].map(e => e.getAttribute('data-person')),
        teams: [...document.querySelectorAll('#cuTeams .cu-team')].map(e => e.getAttribute('data-team')),
        roles_explained: document.querySelectorAll('#customerBody .cu-roles dt').length,
        text: document.getElementById('customerSection').innerText,
      }) !== null`, 'the Customer section with its people');
      const lists = await cdp.eval(`window.__lists`);
      const r = {
        // The page as served names no customers.js; the script arrived after
        // Settings asked the hub which customers its person keeps.
        meta_before: await cdp.eval(`fetch('/').then(r => r.text()).then(t => t.indexOf('cloop-customers-src') !== -1)`),
        after_asking: await cdp.eval(`(() => {
          const res = performance.getEntriesByType('resource');
          const asked = res.find(e => e.name.indexOf('/api/customers') !== -1 && e.name.indexOf('/api/customers/') === -1);
          const script = res.find(e => e.name.indexOf('/assets/customers.') !== -1);
          return !!asked && !!script && script.startTime >= asked.responseEnd;
        })()`),
        scripts: await cdp.eval(SCRIPTS),
        ...lists,
      };
      r.fit = await cdp.eval(FIT);
      out[view.name] = r;
      await shot(cdp, '#customerSection', 'customer-section-' + view.name);
      if (view.name !== 'desktop') continue;

      // The controls, once, on the desktop.
      await type(cdp, '#cuTeamSlug', 'ops');
      await type(cdp, '#cuTeamName', 'Operations');
      await click(cdp, '#customerSection button[data-cu="createTeam"]');
      await waitFor(cdp, `!!document.querySelector('#cuTeams .cu-team[data-team="acme.ops"]')`, 'the new team', `document.getElementById('cuNote').textContent`);
      await type(cdp, '#cuTeams [data-team-add="acme.ops"]', 'Mo@Acme.example');
      await click(cdp, '#cuTeams button[data-cu="addMember"][data-arg="acme.ops"]');
      await waitFor(cdp, `!!document.querySelector('#cuTeams button[data-cu="dropMember"][data-identity="mo@acme.example"]')`,
        'mo on the team', `document.getElementById('cuNote').textContent`);
      await cdp.eval(`(() => {
        document.querySelector('[data-share-project="acme.ops"]').value = ${JSON.stringify(PROJECT)};
        document.querySelector('[data-share-role="acme.ops"]').value = 'operator';
        return true;
      })()`);
      await click(cdp, '#cuTeams button[data-cu="share"][data-arg="acme.ops"]');
      await waitFor(cdp, `!!document.querySelector('#cuTeams .cu-team[data-team="acme.ops"] button[data-cu="unshare"]')`,
        'the share on the team', `document.getElementById('cuNote').textContent`);
      await click(cdp, '#cuTeams button[data-cu="renameTeam"][data-arg="acme.ops"]');
      await waitFor(cdp, `(document.querySelector('#cuTeams .cu-team[data-team="acme.ops"]') || {}).innerText.indexOf('Operations team') !== -1`,
        'the renamed team');
      out.server_after_team = await ctl('GET', '/state');

      await type(cdp, '#cuInviteEmail', 'nia@acme.example');
      await click(cdp, '#customerSection button[data-cu="invite"]');
      await waitFor(cdp, `((document.getElementById('cuLinkURL') || {}).value || '').indexOf('/invite#cloop_inv1_') !== -1`,
        'the invitation link', `document.getElementById('cuNote').textContent`);
      out.link = await cdp.eval(`document.getElementById('cuLinkURL').value`);
      await waitFor(cdp, `!!document.querySelector('#cuInvitations .cu-invite')`, 'the invitation in the list');
      out.invitations = await cdp.eval(`[...document.querySelectorAll('#cuInvitations .cu-invite')].map(e => e.innerText)`);
      out.fit_after = await cdp.eval(FIT);
      await shot(cdp, '#customerSection', 'customer-section-after');
    }

    // ── the invitee, on a phone, follows the link ──
    if (!out.link) throw new Error('no invitation link to follow');
    await setCookie(cdp, 'nia');
    await cdp.send('Page.navigate', {url: out.link});
    await waitFor(cdp, `!!document.getElementById('accept') && document.getElementById('invitation') &&
      !document.getElementById('invitation').hidden`, 'the invitation', `document.getElementById('lead') && document.getElementById('lead').textContent`);
    out.invite_page = await cdp.eval(`({
      title: document.getElementById('title').textContent,
      customer: document.getElementById('customer').textContent,
      role: document.getElementById('role').textContent,
      hash: location.hash,
      href: location.href,
      warns: !document.getElementById('confines').hidden,
      overflow_px: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      width: window.innerWidth,
    })`);
    await shot(cdp, 'main', 'invitation-page-phone');
    await click(cdp, '#accept');
    await waitFor(cdp, `(document.getElementById('title') || {}).textContent.indexOf('You joined') === 0`, 'the joined page',
      `document.getElementById('status').textContent`);
    out.joined = await cdp.eval(`({title: document.getElementById('title').textContent, lead: document.getElementById('lead').textContent,
      stored: sessionStorage.getItem('cloop_invite')})`);
    await shot(cdp, 'main', 'invitation-joined-phone');
    out.server_after_join = await ctl('GET', '/state');
    out.dialogs = dialogs;
    out.thrown = thrown.slice(0, 10);
    process.stdout.write(JSON.stringify(out, null, 2));
  } catch (e) {
    out.error = {message: String(e && e.message || e)};
    out.dialogs = dialogs;
    out.thrown = thrown.slice(0, 10);
    out.probe = await evalSafe(cdp, `Promise.all(['/api/projects', '/api/state', '/api/me'].map(u => fetch(u).then(r => r.text().then(t => u + ' ' + r.status + ' ' + t.slice(0, 160)))))`);
    out.debug = await evalSafe(cdp, `({location: location.href,
      note: (document.getElementById('cuNote') || {}).textContent,
      active: [...document.querySelectorAll('.tab-panel.active')].map(p => p.id)})`);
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
