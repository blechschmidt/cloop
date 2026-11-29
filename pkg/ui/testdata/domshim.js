// domshim.js — the smallest browser the dashboard bundle will run in.
//
// pkg/ui/assets/js/*.js is shipped as one IIFE that talks to a DOM, a fetch,
// and a WebSocket. Every frontend gate in this package greps that source as
// text, which is why the multi-project scoping bug class kept coming back:
// text cannot express "a frame that arrives after the user clicked another
// project must not render". Running the real bundle against this shim can.
//
// It is deliberately dumb — elements auto-vivify, selectors return nothing,
// layout does not exist. The only parts modelled with care are the two the
// scoping tests actually assert on:
//
//   fetch      — routes by ?project_idx=N, like resolveWorkDir does, so a
//                request for the wrong project returns the wrong project's
//                data rather than silently the right one.
//   WebSocket  — every instance is recorded and never delivers anything on
//                its own, so a test drives the exact frame interleaving it
//                wants, including frames on a socket the bundle has closed.

'use strict';

// The bundle assumes a browser's window === globalThis identity: it reads
// bare `fetch` but assigns `window.fetch`, and both have to be the same slot.
globalThis.window = globalThis;

// ── elements ────────────────────────────────────────────────────────────────

function mkClassList() {
  const set = new Set();
  return {
    add:      (...c) => c.forEach(x => set.add(x)),
    remove:   (...c) => c.forEach(x => set.delete(x)),
    contains: c => set.has(c),
    toggle:   (c, force) => {
      const on = force === undefined ? !set.has(c) : !!force;
      if (on) set.add(c); else set.delete(c);
      return on;
    },
    get length() { return set.size; },
    _all: set,
  };
}

// ── focus ───────────────────────────────────────────────────────────────────
//
// Modelled because the dictation router (Task 20309) sends a transcript to
// whichever field holds the caret, and has to tell a caret the *user* placed
// apart from one a dialog placed on the way in. That distinction is entirely
// about which focus events fire and when, so it cannot be asserted against a
// DOM where focus() is a no-op.
//
// Deliberately still thin: focus() moves activeElement and dispatches focusin
// to the document's capture listeners, which is the whole of what the router
// reads. No focusout, no tab order, no notion of what is focusable.
const _docListeners = {};

function fireDocumentEvent(type, ev) {
  const fns = _docListeners[type];
  if (!fns) return;
  for (let i = 0; i < fns.length; i++) fns[i](ev);
}

function setActiveElement(el) {
  globalThis.document.activeElement = el;
  fireDocumentEvent('focusin', {type: 'focusin', target: el});
}

function mkElement(id) {
  const attrs = {};
  const el = {
    id: id || '',
    innerHTML: '',
    textContent: '',
    value: '',
    // Auto-vivified elements have no markup to derive these from, so a test
    // that cares states them: `f.tagName = 'INPUT'; f.type = 'text'`. The Go
    // side is what checks those claims match the real index.html — see
    // TestDashboard_DictationFieldsAreDictatable.
    tagName: 'DIV',
    type: '',
    placeholder: '',
    readOnly: false,
    selectionStart: null,
    selectionEnd: null,
    checked: false,
    disabled: false,
    selectedIndex: 0,
    options: [],
    children: [],
    dataset: {},
    style: {},
    classList: mkClassList(),
    scrollTop: 0,
    scrollHeight: 0,
    clientHeight: 0,
    offsetWidth: 0,
    parentNode: null,
    setAttribute: (k, v) => { attrs[k] = String(v); },
    getAttribute: k => (k in attrs ? attrs[k] : null),
    removeAttribute: k => { delete attrs[k]; },
    hasAttribute: k => k in attrs,
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => true,
    appendChild: c => { el.children.push(c); return c; },
    removeChild: c => { el.children = el.children.filter(x => x !== c); return c; },
    insertAdjacentHTML: () => {},
    // `#id` only. Enough for openOverlay's opts.focus, which is how the edit
    // modal puts the caret in its Title field — the exact move the dictation
    // router has to recognise as the page's and not the user's. Anything else
    // still returns nothing, as it always did.
    querySelector: sel => (/^#[\w-]+$/.test(String(sel))
      ? globalThis.document.getElementById(String(sel).slice(1)) : null),
    querySelectorAll: () => [],
    closest: () => null,
    // There is no tree here, so this cannot answer the question it is asked;
    // it says yes rather than no because every caller uses it to *exclude*
    // something, and a shim that excluded everything would silently disable
    // the features under test rather than reporting on them.
    contains: () => true,
    remove: () => {},
    focus: () => { setActiveElement(el); },
    blur: () => { if (globalThis.document.activeElement === el) setActiveElement(globalThis.document.body); },
    setSelectionRange: (s, e) => { el.selectionStart = s; el.selectionEnd = e; },
    click: () => {},
    select: () => {},
    scrollIntoView: () => {},
    getBoundingClientRect: () => ({top: 0, left: 0, width: 0, height: 0, right: 0, bottom: 0}),
  };
  return el;
}

const _elements = new Map();

globalThis.document = {
  // Auto-vivifying: the bundle touches hundreds of IDs across panels that no
  // scoping test cares about, and a null here would throw before reaching the
  // assertion. Tests read back the ones they named.
  getElementById(id) {
    if (!_elements.has(id)) _elements.set(id, mkElement(id));
    return _elements.get(id);
  },
  createElement: tag => mkElement('<' + tag + '>'),
  createTextNode: t => ({textContent: t}),
  querySelector: () => null,
  querySelectorAll: () => [],
  // Recorded rather than dropped, so an element's focus() can reach the
  // capture-phase focusin listener the dictation router installs. Nothing here
  // dispatches on its own — as with the WebSocket above, the test is the only
  // source of events.
  addEventListener: (type, fn) => { (_docListeners[type] ||= []).push(fn); },
  removeEventListener: (type, fn) => {
    const fns = _docListeners[type];
    if (fns) _docListeners[type] = fns.filter(f => f !== fn);
  },
  // For a scenario standing in for the browser: `{type, target}` reaches the
  // listeners above as an event would. The bundle never calls it.
  dispatchEvent: ev => { fireDocumentEvent(ev.type, ev); return true; },
  documentElement: mkElement('html'),
  body: mkElement('body'),
  head: mkElement('head'),
  hidden: false,
  visibilityState: 'visible',
  cookie: '',
  title: '',
};
// Where the caret is. A real document starts with it on the body, and so does
// this one: "nothing is focused" and "the body is focused" are the same state,
// and code that compares against activeElement must not see undefined.
globalThis.document.activeElement = globalThis.document.body;

// ── deferred panels ─────────────────────────────────────────────────────────
//
// The bundle fetches a deferred panel (static.go, deferredScripts) by appending
// a <script> whose src the page names in a <meta name="cloop-<name>-src">. A
// browser fetches and runs it; this shim runs the file from assets/js/deferred/
// and fires onload a tick later, so a scenario reaches a deferred panel the way
// the page does — through panelAct — and never by a back door (Task 20386).
// __harness.deferredFail[name] makes that fetch fail instead.
{
  const fs = require('fs');
  const path = require('path');
  const vm = require('vm');
  const dir = path.join(__dirname, '..', 'assets', 'js', 'deferred');
  const file = name => path.join(dir, name + '.js');
  globalThis.document.querySelector = sel => {
    const m = /^meta\[name="cloop-([\w-]+)-src"\]$/.exec(String(sel));
    return m && fs.existsSync(file(m[1])) ? {getAttribute: () => 'deferred:' + m[1]} : null;
  };
  const head = globalThis.document.head;
  head.appendChild = c => {
    head.children.push(c);
    const m = /^deferred:([\w-]+)$/.exec(String(c.src || ''));
    if (m) {
      setTimeout(() => {
        if (globalThis.__harness.deferredFail[m[1]]) { if (c.onerror) c.onerror(new Error('fetch failed')); return; }
        vm.runInThisContext(fs.readFileSync(file(m[1]), 'utf8'), {filename: file(m[1])});
        if (c.onload) c.onload();
      }, 0);
    }
    return c;
  };
}

// ── storage ─────────────────────────────────────────────────────────────────

function mkStorage() {
  const m = new Map();
  return {
    getItem: k => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => m.set(k, String(v)),
    removeItem: k => m.delete(k),
    clear: () => m.clear(),
    key: i => Array.from(m.keys())[i] ?? null,
    get length() { return m.size; },
  };
}
globalThis.localStorage = mkStorage();
globalThis.sessionStorage = mkStorage();

// ── environment ─────────────────────────────────────────────────────────────

globalThis.location = {
  protocol: 'https:', host: 'hub.example', hostname: 'hub.example',
  origin: 'https://hub.example', pathname: '/', search: '', hash: '', href: 'https://hub.example/',
  reload: () => {}, assign: () => {}, replace: () => {},
};
// defineProperty, not assignment: node ships a getter-only global navigator.
Object.defineProperty(globalThis, 'navigator', {
  value: {
    userAgent: 'domshim', language: 'en-US', clipboard: {writeText: async () => {}},
    // Tracks are handed back so a test can assert the microphone was released;
    // the dictation code stops every one of them before it uploads.
    mediaDevices: {
      getUserMedia: async () => ({
        getTracks: () => globalThis.__harness.micTracks,
      }),
    },
  },
  writable: true, configurable: true,
});
// A microphone that produces one chunk and stops. Enough to drive dictation
// end to end — press, record, release, POST, route the transcript — without a
// browser, which matters because everything interesting about Task 20309
// happens *after* the audio and would otherwise be unreachable from here.
//
// The gesture itself is not modelled and is not meant to be: pointer capture,
// the click synthesised after touchend and the empty-clip analyser are real
// browser behaviour, and ptt_browser.js drives them in real Chromium.
//
// No AudioContext on purpose. listenForSound treats a missing one as "cannot
// measure, assume speech", which is the branch a test wants: the alternative is
// modelling a level meter to tell the router something it already knows.
globalThis.MediaRecorder = class FakeMediaRecorder {
  static isTypeSupported() { return true; }
  constructor(stream, opts) {
    this.stream = stream;
    this.state = 'inactive';
    this.mimeType = (opts && opts.mimeType) || 'audio/webm';
    this.ondataavailable = this.onstop = null;
  }
  start() { this.state = 'recording'; }
  stop() {
    this.state = 'inactive';
    if (this.ondataavailable) this.ondataavailable({data: {size: 1024}});
    if (this.onstop) this.onstop();
  }
};
globalThis.matchMedia = () => ({matches: false, addListener: () => {}, removeListener: () => {}, addEventListener: () => {}, removeEventListener: () => {}});
// Window listeners are kept, by type, so the history below can fire popstate.
// Nothing else is ever dispatched to them: dispatchEvent stays a no-op.
const windowListeners = {};
globalThis.addEventListener = (type, fn) => { (windowListeners[type] ||= []).push(fn); };
globalThis.removeEventListener = (type, fn) => {
  const l = windowListeners[type] || [];
  if (l.includes(fn)) l.splice(l.indexOf(fn), 1);
};
globalThis.dispatchEvent = () => true;

// ── history ─────────────────────────────────────────────────────────────────
//
// The session history the address bar steps through (Task 20534). pushState
// and replaceState move the address; back, forward and go move along the
// entries and fire popstate a task later, as a browser does. A scenario that
// sets location.search before the bundle runs is loading that address: the
// entry on screen is always read back from location before it is left.
// __harness.history lists every call, so a scenario can tell a new entry from
// one written in place.
const historyEntries = [{url: '/', state: null}];
let historyAt = 0;

function setAddress(url) {
  const u = new URL(String(url), 'https://hub.example' + location.pathname + location.search);
  location.pathname = u.pathname;
  location.search = u.search;
  location.hash = u.hash;
  location.href = u.href;
}

globalThis.history = {
  get length() { return historyEntries.length; },
  get state() { return historyEntries[historyAt].state; },
  scrollRestoration: 'auto',
  pushState(state, title, url) {
    historyEntries[historyAt].url = location.pathname + location.search;
    historyEntries.splice(historyAt + 1);
    historyEntries.push({state});
    historyAt++;
    setAddress(url);
    historyEntries[historyAt].url = location.pathname + location.search;
    harness.history.push({op: 'push', url: historyEntries[historyAt].url});
  },
  replaceState(state, title, url) {
    setAddress(url);
    historyEntries[historyAt] = {state, url: location.pathname + location.search};
    harness.history.push({op: 'replace', url: historyEntries[historyAt].url});
  },
  go(n) {
    historyEntries[historyAt].url = location.pathname + location.search;
    const to = historyAt + (n || 0);
    if (!n || to < 0 || to >= historyEntries.length) return;
    setTimeout(() => {
      historyAt = to;
      setAddress(historyEntries[to].url);
      harness.history.push({op: 'traverse', url: historyEntries[to].url});
      for (const fn of (windowListeners.popstate || []).slice()) fn({type: 'popstate', state: historyEntries[to].state});
    }, 0);
  },
  back() { this.go(-1); },
  forward() { this.go(1); },
};
globalThis.scrollTo = () => {};
globalThis.getComputedStyle = () => ({getPropertyValue: () => ''});
globalThis.requestAnimationFrame = fn => setTimeout(() => fn(Date.now()), 0);
globalThis.cancelAnimationFrame = id => clearTimeout(id);
globalThis.IntersectionObserver = class { observe() {} unobserve() {} disconnect() {} };
globalThis.MutationObserver = class { observe() {} disconnect() {} };
globalThis.ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
globalThis.alert = () => {};
globalThis.confirm = () => true;
globalThis.prompt = () => null;
globalThis.Notification = class { static permission = 'default'; static requestPermission() { return Promise.resolve('default'); } };

// ── harness state ───────────────────────────────────────────────────────────

const harness = {
  // Per-project payloads keyed by the index the client passes as ?project_idx.
  // A test fills these; anything unset is served as the primary project, which
  // is what the server does when a stream carries no index.
  states: {},
  projects: {projects: [], stats: {}, multi_project: true},
  me: {oidc_enabled: false, authenticated: false, permissions: null},
  sockets: [],       // every WebSocket the bundle has constructed, in order
  eventSources: [],
  requests: [],      // every URL fetched, in order
  routes: {},        // extra canned responses, keyed by path prefix
  // HTTP status per route prefix, defaulting to 200. Needed because the
  // bundle's parseAPIResponse branches on the status before it looks at the
  // body: 401 reopens the login modal and 403 rejects the promise, so a
  // renderer that only handles an error *body* still leaves "Loading…" on
  // screen for a caller whose role was refused. A body alone cannot express
  // that difference.
  routeStatus: {},
  // Response headers per route prefix, names lower-cased as fetch's Headers
  // compares them. A 401 from a single sign-on hub carries X-Cloop-Sign-In,
  // and that header — not the status — is what tells the bundle to send the
  // user to the identity provider rather than to the token prompt.
  routeHeaders: {},
  // The microphone tracks getUserMedia hands out, each recording whether it was
  // stopped. A live one after a completed dictation is the browser's recording
  // indicator left lit with nothing able to turn it off.
  micTracks: [{live: true, stop() { this.live = false; }}],
  // Deferred panels whose fetch fails, by name (see "deferred panels" above).
  deferredFail: {},
  // Every history call the page made, in order: {op: 'push' | 'replace' |
  // 'traverse', url}, the url the address then showed.
  history: [],
};
globalThis.__harness = harness;

// projectIdxOf mirrors resolveWorkDir: an absent index means the primary
// project, not "no project". That fallback is the whole reason an unscoped
// stream can deliver another project's state.
function projectIdxOf(url) {
  const m = /[?&]project_idx=(\d+)/.exec(String(url));
  return m ? Number(m[1]) : 0;
}

function stateFor(idx) {
  return harness.states[idx] ?? harness.states[0] ?? {};
}

// ── fetch ───────────────────────────────────────────────────────────────────

function jsonResponse(body, status, headers) {
  // A route whose value is {__sse: '…'} answers as an event stream — the plan
  // assistant's — delivered whole in one read.
  if (body && typeof body.__sse === 'string') {
    const bytes = new TextEncoder().encode(body.__sse);
    let sent = false;
    return Promise.resolve({
      ok: true, status: 200, headers: {get: () => 'text/event-stream'},
      body: {getReader: () => ({read: () => Promise.resolve(sent ? {done: true} : (sent = true, {done: false, value: bytes}))})},
      text: () => Promise.resolve(body.__sse),
    });
  }
  const text = JSON.stringify(body);
  const h = {};
  for (const [k, v] of Object.entries(headers || {})) h[k.toLowerCase()] = String(v);
  return Promise.resolve({
    ok: (status || 200) < 400,
    status: status || 200,
    headers: {get: name => h[String(name).toLowerCase()] ?? null},
    json: () => Promise.resolve(JSON.parse(text)),
    text: () => Promise.resolve(text),
  });
}

globalThis.fetch = function(url, opts) {
  const u = String(url);
  // The body is recorded as well as the URL: for a mutation the interesting
  // question is not that the bundle called the endpoint but what it asked for,
  // and a reorder is entirely payload — same method, same path, every time.
  harness.requests.push({
    url: u,
    method: (opts && opts.method) || 'GET',
    body: (opts && opts.body) || null,
  });

  // Insertion order, so a test that registers both '/api/executors/edge-1'
  // and '/api/executors' must register the longer one first — the same
  // longest-prefix discipline ServeMux applies for it, stated here because
  // this loop does not.
  for (const prefix of Object.keys(harness.routes)) {
    if (u.startsWith(prefix)) {
      return jsonResponse(harness.routes[prefix], harness.routeStatus[prefix], harness.routeHeaders[prefix]);
    }
  }
  if (u.startsWith('/api/state'))    return jsonResponse(stateFor(projectIdxOf(u)));
  if (u.startsWith('/api/projects')) return jsonResponse(harness.projects);
  if (u.startsWith('/api/me'))       return jsonResponse(harness.me);
  if (u.startsWith('/api/livelog'))  return jsonResponse({lines: [], running: false});
  return jsonResponse({});
};

// ── WebSocket ───────────────────────────────────────────────────────────────

// Nothing is delivered automatically. A browser's socket is a queue the
// network fills; here the test is the network, so it decides which socket
// delivers what and in which order — including a socket the bundle has
// already called close() on, whose frames a browser still dispatches until
// the closing handshake completes.
globalThis.WebSocket = class FakeWebSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;

  constructor(url) {
    this.url = String(url);
    this.projectIdx = /[?&]project_idx=/.test(this.url) ? projectIdxOf(this.url) : null;
    this.readyState = FakeWebSocket.CONNECTING;
    this.sent = [];
    this.onopen = this.onmessage = this.onclose = this.onerror = null;
    harness.sockets.push(this);
  }

  send(d) { this.sent.push(d); }

  close() {
    // Matches the browser: close() starts a handshake and returns. The socket
    // is not dead yet, and frames already in flight still reach onmessage.
    this.readyState = FakeWebSocket.CLOSING;
  }

  // -- test-driven -----------------------------------------------------------
  open()          { this.readyState = FakeWebSocket.OPEN; if (this.onopen) this.onopen({}); }
  deliver(type, data) { if (this.onmessage) this.onmessage({data: JSON.stringify({type, data})}); }
  finishClose()   { this.readyState = FakeWebSocket.CLOSED; if (this.onclose) this.onclose({code: 1000}); }
};

globalThis.EventSource = class FakeEventSource {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSED = 2;
  constructor(url) {
    this.url = String(url);
    this.listeners = {};
    this.readyState = FakeEventSource.CONNECTING;
    this.onopen = this.onmessage = this.onerror = null;
    harness.eventSources.push(this);
  }
  addEventListener(t, fn) { (this.listeners[t] ||= []).push(fn); }
  removeEventListener() {}
  close() { this.readyState = FakeEventSource.CLOSED; }
  open() { this.readyState = FakeEventSource.OPEN; if (this.onopen) this.onopen({}); }
  deliver(type, data) {
    const ev = {data: JSON.stringify(data)};
    if (type === 'message') { if (this.onmessage) this.onmessage(ev); return; }
    for (const fn of this.listeners[type] || []) fn(ev);
  }
};

// ── assertion helpers ───────────────────────────────────────────────────────

// A settled microtask+timer queue. The bundle chains promises off fetch, so a
// scenario step is only complete once those have run.
globalThis.__settle = async function(rounds) {
  for (let i = 0; i < (rounds || 3); i++) {
    await new Promise(r => setTimeout(r, 0));
  }
};

// What the user is looking at on the Tasks tab. IDs, not titles: the markup
// escapes titles and prefixes pinned ones with a badge, whereas data-task-id
// is what every action on the row dispatches on.
globalThis.__renderedTaskIds = function() {
  const html = document.getElementById('taskListFull').innerHTML || '';
  const out = [];
  const re = /data-task-id="(\d+)"/g;
  let m;
  while ((m = re.exec(html)) !== null) out.push(Number(m[1]));
  return out;
};
