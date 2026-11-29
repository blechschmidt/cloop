// ── Sandbox attach terminal (Task 20265) ─────────────────────────────────────
//
// A shell inside the sandbox a *running* task is executing in, opened from the
// task's details. Whether the Attach button is pressable is the bundle's to
// decide (_atLoadInfo in 12-task-crud.js, while the details paint); this is the
// terminal the press opens.
//
// Writing is a second permission (sandbox.attach.write). Its absence downgrades
// the session to read-only instead of refusing it, so the input is disabled and
// says so rather than silently swallowing keystrokes.
//
// The screen is a <pre>, not a terminal emulator: escape sequences are stripped
// rather than interpreted, and input is submitted a line at a time. That is
// deliberate — this is the convenience path for "what is it doing right now",
// and `cloop task attach --write` is the full-fidelity one.
//
// Fetched on the first Attach rather than bundled (static.go, deferredScripts):
// Task 20534 moved it here, markup and all, to pay for the dashboard's
// addresses. It runs outside the dashboard's IIFE, so it is handed the helpers
// it calls, and the only name it puts on window is the factory.
(function () {
  'use strict';

  window.cloopAttachPanel = function (h) {
    const {esc, pUrl, authHeaders} = h;
    const {openOverlay, closeOverlay} = window;
    const el = id => document.getElementById(id);
    let sock = null;   // live terminal socket, or null
    let taskID = null; // task the socket belongs to
    let buf = '';      // retained screen text, capped at MAX_CHARS

    // A chatty sandbox — a build log, a test suite — emits megabytes in
    // seconds. The cap is on the retained string rather than on the DOM node,
    // because the node is rewritten from the string on every frame; without it
    // the tab grows until it dies, on the one screen an operator leaves open
    // the longest.
    const MAX_CHARS = 200000;

    // CSI (colour, cursor movement) and OSC (window title) sequences. Anything
    // the server sends that is not one of these — including a sequence split
    // across two frames — renders as-is. That is the accepted cost of not
    // shipping a terminal emulator: garbage on screen is recoverable, a
    // swallowed line is not.
    const CSI_RE = /\x1b\[[0-9;?]*[ -\/]*[@-~]/g;
    const OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;

    // stripANSI makes sandbox output safe to drop into a <pre>.
    //
    // A lone \r becomes a newline rather than being dropped. A terminal would
    // use it to overwrite the line in place; a <pre> cannot, so the choice is
    // between a progress bar that mashes every update onto one unreadable line
    // (dropping) and one that leaves a readable line per update (newline). The
    // verbose option is the one that never hides output.
    function stripANSI(s) {
      return String(s == null ? '' : s)
        .replace(OSC_RE, '')
        .replace(CSI_RE, '')
        .replace(/\r\n/g, '\n')
        .replace(/\r/g, '\n');
    }

    // append writes to the screen, preserving the reader's scroll position.
    //
    // Auto-scrolling unconditionally would yank a reader who has scrolled up
    // to read an error back to the bottom on the next output frame — which, on
    // a running build, is immediately.
    function append(text) {
      buf += text;
      if (buf.length > MAX_CHARS) buf = buf.slice(buf.length - MAX_CHARS);
      const scr = el('at-screen');
      if (!scr) return;
      const nearBottom = (scr.scrollHeight - scr.scrollTop - scr.clientHeight) < 40;
      scr.textContent = buf;
      if (nearBottom) scr.scrollTop = scr.scrollHeight;
    }

    // note appends a hub-generated line (an error, a close reason). Bracketed
    // so it cannot be mistaken for something the sandbox printed.
    function note(msg) {
      append('\n[' + String(msg == null ? '' : msg) + ']\n');
    }

    function banner(html) {
      el('at-banner').innerHTML = html;
    }

    // geometry estimates a character grid from the screen's pixel box, so the
    // PTY the server allocates is roughly the size of what the reader can see
    // and the sandbox's own line wrapping lands in the right place. The
    // divisors track .at-screen's 12px monospace / 17px line-height in
    // app.css; the clamps keep a collapsed or not-yet-laid-out element (width
    // 0) from asking for a 0x0 PTY.
    function geometry() {
      let cols = 80, rows = 24;
      const scr = el('at-screen');
      if (scr) {
        const box = (typeof scr.getBoundingClientRect === 'function') ? scr.getBoundingClientRect() : null;
        const w = (box && box.width) || scr.offsetWidth || 0;
        const ht = (box && box.height) || scr.clientHeight || 0;
        if (w > 0) cols = Math.floor(w / 8);
        if (ht > 0) rows = Math.floor(ht / 17);
      }
      cols = Math.max(20, Math.min(400, cols));
      rows = Math.max(5, Math.min(200, rows));
      return {rows: rows, cols: cols};
    }

    // socketURL turns the project-scoped HTTP path into an absolute ws:// one.
    //
    // pUrl() is what carries ?project_idx, and it returns a relative URL, so
    // the scheme swap has to happen after resolving it against the page.
    // Building the string by hand instead would mean re-implementing pUrl's
    // query handling — exactly the omission behind the recurring "acts on the
    // wrong project" bug.
    //
    // The token rides as a query parameter because a WebSocket handshake
    // cannot carry an Authorization header; /api/ws does the same.
    function socketURL(id) {
      const u = new URL(pUrl('/api/tasks/' + id + '/attach'), location.href);
      u.protocol = (location.protocol === 'https:') ? 'wss:' : 'ws:';
      const geo = geometry();
      u.searchParams.set('rows', String(geo.rows));
      u.searchParams.set('cols', String(geo.cols));
      const token = (authHeaders().Authorization || '').slice(7);
      if (token) u.searchParams.set('token', token);
      return u.toString();
    }

    function setInput(enabled, placeholder) {
      const inp = el('at-input');
      inp.disabled = !enabled;
      inp.placeholder = placeholder;
    }

    // open starts a session for task id, over the details it was opened from:
    // the terminal is a side view of the task being read, and closing it has
    // to return the reader to where they were. info is the bundle's last
    // /attach/info answer.
    function open(id, info) {
      // A second Attach on a live session would leak the first socket.
      closeSocket('replaced by a new session');
      taskID = id;
      buf = '';
      el('at-screen').textContent = '';
      el('at-title').textContent = 'Sandbox Terminal — Task #' + id;
      banner('Connecting…');
      // can_write from /attach/info is only a preview. The server re-decides
      // it when the socket opens and the `ready` frame is authoritative — this
      // just avoids telling someone who may write "Read-only session" for the
      // length of a handshake, which reads as a refusal rather than as a wait.
      setInput(false, (info && info.can_write) ? 'Connecting…' : 'Read-only session');
      openOverlay('at-overlay', {dismiss: close});

      let s;
      try { s = new WebSocket(socketURL(id)); }
      catch (_) { banner('<span class="at-ro">Could not open a terminal session.</span>'); return; }
      sock = s;

      s.onmessage = ev => {
        // A frame that arrives on a socket we have already replaced belongs to
        // a session the reader has left; rendering it would interleave two
        // sandboxes.
        if (sock !== s) return;
        let m;
        try { m = JSON.parse(ev.data); } catch (_) { return; }
        if (!m || !m.type) return;
        switch (m.type) {
          case 'ready': {
            const where = m.executor ? ' on <strong>' + esc(m.executor) + '</strong>' : '';
            const mode = m.writable
              ? '<span class="at-rw">read-write</span>'
              : '<span class="at-ro">read-only</span>';
            banner('Task #' + esc(String(taskID)) + where + ' — ' + mode +
              (m.tty ? ' · TTY' : '') +
              (m.message ? ' · ' + esc(m.message) : ''));
            setInput(!!m.writable, m.writable ? 'Type a command and press Enter' : 'Read-only session');
            break;
          }
          case 'data':
            append(stripANSI(m.data));
            break;
          case 'error':
            note(m.message || 'session error');
            break;
          case 'closed':
            note(m.message || 'session closed');
            setInput(false, 'Session closed');
            break;
        }
      };
      s.onerror = () => {
        if (sock !== s) return;
        banner('<span class="at-ro">The terminal connection failed.</span>');
      };
      s.onclose = () => {
        if (sock !== s) return;
        sock = null;
        note('disconnected');
        setInput(false, 'Session closed');
      };
    }

    // closeSocket ends the session politely — the server releases the
    // sandbox's attach slot on {"type":"close"}, whereas a bare socket close
    // leaves it held until the read side times out.
    function closeSocket(reason) {
      const s = sock;
      sock = null;
      if (!s) return;
      try {
        if (s.readyState === WebSocket.OPEN) s.send(JSON.stringify({type: 'close'}));
      } catch (_) {}
      try { s.close(); } catch (_) {}
      if (reason) note(reason);
    }

    function close() {
      closeSocket('');
      taskID = null;
      buf = '';
      el('at-screen').textContent = '';
      banner('');
      setInput(false, 'Read-only session');
      el('at-input').value = '';
      closeOverlay('at-overlay');
    }

    // send submits the input line. A line-at-a-time input rather than raw key
    // capture: capturing keys in the browser would promise an interactive
    // terminal this transport does not deliver (no local echo, no signal
    // keys); a text field promises exactly what it does.
    function send() {
      const inp = el('at-input');
      if (!sock || sock.readyState !== WebSocket.OPEN) return;
      const line = inp.value;
      inp.value = '';
      try { sock.send(JSON.stringify({type: 'stdin', data: line + '\n'})); }
      catch (_) { note('could not send input'); }
    }

    return h.mount({open, close, send}, null, null, `
<div id="at-overlay" data-overlay="class:open" data-dismiss="close">
  <div id="at-modal" role="dialog" aria-modal="true" aria-labelledby="at-title">
    <div class="td-header">
      <h2 id="at-title">Sandbox Terminal</h2>
      <button class="td-close" data-act="close" aria-label="Close">&times;</button>
    </div>
    <div id="at-banner" class="at-banner"></div>
    <pre id="at-screen" class="at-screen" tabindex="0" aria-live="polite"></pre>
    <div class="modal-footer">
      <input class="form-input" id="at-input" placeholder="Read-only session" disabled data-enter="send"
             autocomplete="off" spellcheck="false" style="flex:1;font-family:var(--mono,monospace)">
      <button class="btn" data-act="close">Close</button>
    </div>
  </div>
</div>`);
  };
})();
