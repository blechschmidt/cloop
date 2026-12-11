// ── Egress proxy section (Task 20542) ────────────────────────────────────────
//
// A project's egress proxy configuration on its Overview: how its runs use the
// hub's egress proxy, the proxy-only credentials it binds and where each is
// presented, the SSH relay's hosts, whether the executor's firewall lets the
// proxy take its runs to each bound destination, the sessions live now, and
// the newest credentials presented and refused.
//
// The hub renders all of it per viewer (GET /api/projects/{idx}/egress, and
// each project_egress push): a credential's name only to whom may know it, the
// firewall's detail only to the project's config.write holders, the controls
// only to who may use them. No answer carries a credential's value, so there is
// none here to hide. Binding asks for a recent sign-in on a hub with single
// sign-on, which h.api's 401 handling turns into "Confirm it's you" and a
// replay; unbinding does not.
//
// Fetched on demand like the Readers section, which it follows on the page.
// It runs outside the dashboard's IIFE and sees only the helpers it is handed
// (panelHelpers); the one name it puts on window is its factory. Its controls
// are data-eg attributes routed by its own listeners.
(function () {
  'use strict';

  window.cloopEgressPanel = function (h) {
    const esc = h.esc;
    let shown = null;     // the path whose configuration is on screen
    let shownIdx = null;
    let view = null;      // the configuration on screen
    let inflight = null;
    let inflightIdx = null;
    let seq = 0;
    let last = null;
    let reads = 0;
    let drawn = 0;

    const MODE = {
      off: 'not used',
      grant: 'under an egress grant',
      bindings_only: 'bindings only',
      refused: 'runs refused',
    };
    const VIA = {grant: 'the egress grant', firewall: 'the executor’s firewall', unfiltered: 'unfiltered network'};
    const FLAGS = {
      websocket: 'WebSocket', cleartext: 'plain HTTP', commands: 'any command', agent_forwarding: 'agent forwarding',
      x11_forwarding: 'X11 forwarding', port_forwarding: 'port forwarding',
    };
    const ACTIVITY = {injected: 'presented', refused: 'refused', proxy_refused: 'proxy refused'};

    function el(id) { return document.getElementById(id); }

    function route(root, attr, type) {
      root.addEventListener(type, e => {
        const t = e.target.closest ? e.target.closest('[' + attr + ']') : null;
        if (!t || !root.contains(t)) return;
        const fn = ACTS[t.getAttribute(attr)];
        if (fn) fn(t, e);
      });
    }

    // The section's frame, built once and placed after the Readers section,
    // or where that goes when there is none.
    function section() {
      let sec = el('egressSection');
      if (sec) return sec;
      sec = document.createElement('div');
      sec.className = 'section';
      sec.id = 'egressSection';
      sec.style.display = 'none';
      sec.innerHTML =
        '<div class="section-title" id="egressTitle" tabindex="-1" style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">' +
          'Egress proxy<span id="egressMode" class="feat-opt" style="font-weight:400"></span>' +
          '<button class="btn" type="button" id="egressBindBtn" data-eg="openBind" style="margin-left:auto;display:none">Bind a credential</button>' +
        '</div>' +
        '<p class="form-hint" id="egressModeNote" style="margin:0 0 8px"></p>' +
        '<div id="egressBlockers" role="list" style="display:none;margin-bottom:8px"></div>' +
        '<div id="egressFacts" style="display:grid;gap:4px;margin-bottom:12px;font-size:12.5px;overflow-wrap:anywhere"></div>' +
        '<div class="section-title" id="egressBindingsTitle" style="margin-top:12px">Bindings</div>' +
        '<div id="egressBindings" role="list" aria-labelledby="egressBindingsTitle"></div>' +
        '<div id="egressSSHBox"><div class="section-title" id="egressSSHTitle" style="margin-top:16px">SSH relay</div>' +
          '<div id="egressSSH" role="list" aria-labelledby="egressSSHTitle"></div></div>' +
        '<div class="section-title" id="egressSessionsTitle" style="margin-top:16px">Live sessions</div>' +
        '<div id="egressSessions" role="list" aria-labelledby="egressSessionsTitle"></div>' +
        '<div class="section-title" id="egressActivityTitle" style="margin-top:16px">Latest presented and refused</div>' +
        '<div id="egressActivity" role="list" aria-labelledby="egressActivityTitle"></div>';
      const anchor = el('readersSection') || el('membersSection') || el('featuresSection');
      const panel = el('projectPanel');
      if (anchor && anchor.parentNode) anchor.parentNode.insertBefore(sec, anchor.nextSibling);
      else if (panel) panel.appendChild(sec);
      else return null;
      route(sec, 'data-eg', 'click');
      return sec;
    }

    function hide() {
      const sec = el('egressSection');
      if (sec) sec.style.display = 'none';
      shown = null;
      shownIdx = null;
      view = null;
    }

    function pathAt(idx) {
      const d = window._lastProjectsData;
      const p = idx !== null && d && Array.isArray(d.projects) ? d.projects[idx] : null;
      return p ? p.path : null;
    }

    function current() {
      const idx = h.pidx();
      if (idx === null || !shown) return false;
      const want = pathAt(idx);
      return !want || want === shown;
    }

    function base() { return '/api/projects/' + h.pidx() + '/egress'; }

    function when(ts) {
      const t = Date.parse(ts);
      return t > 0 ? h.relTime(new Date(t)) : '';
    }

    function bytes(n) { return h.fmtBytes ? h.fmtBytes(n || 0) : (n || 0) + ' B'; }

    function note(text) {
      return '<div class="feat-note" role="listitem" style="margin-bottom:8px">' + esc(text) + '</div>';
    }

    function fact(label, text) {
      return '<div><span class="sec-count">' + esc(label) + '</span> ' + text + '</div>';
    }

    function code(text) {
      return '<code style="overflow-wrap:anywhere;word-break:break-all">' + esc(text) + '</code>';
    }

    function facts(d) {
      const out = [];
      const p = d.proxy || {};
      if (p.running) {
        out.push(fact('Proxy', 'listening; runs reach it at ' + code(p.endpoint || '') +
          (p.presents ? '' : ' — ' + esc(p.note || 'it presents no credentials'))));
      } else {
        // Said once: when it is why runs are refused, it is the first line.
        out.push(fact('Proxy', esc(d.mode === 'refused' ? 'not running on this hub' : (p.note || 'not running on this hub'))));
      }
      if (d.executor) out.push(fact('Executor', code(d.executor.id) + ' (' + esc(d.executor.kind) + ')'));
      if (d.grant) out.push(fact('Egress grant', code(d.grant.id) + ' — ' + esc(d.grant.summary || '')));
      const s = d.superset || {};
      if (s.note) {
        out.push(fact('Firewall', esc(s.note) + (s.name ? ' <span class="sec-count">(' + esc(s.name) + ')</span>' : '')));
      }
      const ca = d.ca || {};
      if ((ca.hosts || []).length) {
        out.push(fact('Interception CA', 'a new one for each run, valid for ' + ca.hosts.map(code).join(', ') +
          ' alone' + ((ca.fingerprints || []).length ? '; the live runs’ fingerprints are under Live sessions' : '')));
      }
      return out.join('');
    }

    function destLine(dv) {
      const opts = [];
      if (dv.methods && dv.methods.length) opts.push(dv.methods.join(', '));
      (dv.flags || []).forEach(f => opts.push(FLAGS[f] || f));
      if (dv.branches && dv.branches.length) opts.push('branches ' + dv.branches.join(', '));
      const r = dv.reach || {};
      let reach = '';
      if (r.ok) reach = '<span class="sec-chip ok" title="How the proxy reaches it for a run">✓ ' + esc(VIA[r.via] || r.via || 'reachable') + '</span>';
      else if (r.detail) reach = '<span class="sec-chip warn" title="' + esc(r.detail) + '">✗ out of reach</span>';
      return '<div class="eg-dest" style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:4px">' +
        code(dv.url) + (opts.length ? '<span class="sec-count">' + esc(opts.join(' · ')) + '</span>' : '') + reach +
        (r.detail && !r.ok ? '<div class="sec-hint" style="flex-basis:100%">' + esc(r.detail) + '</div>' : '') +
      '</div>';
    }

    function bindingRow(b) {
      const name = b.name_hidden ? 'A credential you can’t see' : (b.secret_name || b.secret_id || 'A deleted credential');
      const meta = [];
      if (b.scheme) meta.push(b.scheme);
      meta.push(b.personal ? (b.mine ? 'yours' : 'personal (' + b.owner + ')') : 'shared');
      if (b.created_by) meta.push('bound by ' + b.created_by);
      const ago = when(b.created_at);
      if (ago) meta.push(ago);
      const notes = [];
      if (b.state !== 'active' && b.state_note) notes.push(b.state_note);
      if (b.expiry_note) notes.push(b.expiry_note);
      return '<div class="feat-row" role="listitem" style="align-items:flex-start">' +
        '<div class="feat-main" style="cursor:default;min-width:0;flex:1 1 auto">' +
          '<span style="font-weight:600;overflow-wrap:anywhere"' + (b.name_hidden ? ' class="sec-count"' : '') + '>' + esc(name) + '</span>' +
          '<span class="feat-branch" style="overflow-wrap:anywhere">' + esc(meta.join(' · ')) + '</span>' +
          (b.destinations || []).map(destLine).join('') +
          notes.map(n => '<div class="sec-hint" style="margin-top:4px">' + esc(n) + '</div>').join('') +
        '</div>' +
        (b.can_unbind ? '<div class="feat-actions"><button class="btn" type="button" data-eg="unbind" data-id="' + esc(b.id) +
          '" data-label="' + esc(name) + '" aria-label="Unbind ' + esc(name) + '">Unbind</button></div>' : '') +
      '</div>';
    }

    function sessionRow(sv) {
      const meta = [];
      if (sv.executor_id) meta.push('on ' + sv.executor_id);
      meta.push(sv.bindings_only ? 'bindings only' : (sv.grant_id ? 'under ' + sv.grant_id : 'grant'));
      meta.push('↑ ' + bytes(sv.bytes_up) + ' ↓ ' + bytes(sv.bytes_down));
      if (sv.requests) meta.push(sv.requests + ' requests');
      const exp = Date.parse(sv.expires_at);
      if (exp > 0) meta.push('renews or ends ' + h.relTime(new Date(exp)));
      if (!sv.here) meta.push('served by another hub member');
      return '<div class="feat-row" role="listitem"><div class="feat-main" style="cursor:default;min-width:0">' +
        '<span style="font-weight:600;overflow-wrap:anywhere">' + esc(sv.run_id ? 'Run ' + sv.run_id : 'Session ' + sv.id) +
          (sv.task_id ? ' · task ' + esc(sv.task_id) : '') + '</span>' +
        '<span class="feat-branch" style="overflow-wrap:anywhere">' + esc(meta.join(' · ')) + '</span>' +
        (sv.ca_fingerprint ? '<div style="margin-top:4px"><span class="sec-count">CA</span> ' + code(sv.ca_fingerprint) + '</div>' : '') +
        ((sv.ssh_hosts || []).length ? '<div style="margin-top:4px"><span class="sec-count">SSH relay</span> ' + sv.ssh_hosts.map(code).join(' ') + '</div>' : '') +
      '</div></div>';
    }

    function activityRow(a) {
      const what = ACTIVITY[a.kind] || a.kind;
      const cls = a.kind === 'injected' ? 'ok' : 'warn';
      const who = a.kind === 'proxy_refused' ? '' : (a.name_hidden ? 'a credential you can’t see' : (a.secret_name || ''));
      const where = a.destination || (a.host ? a.host + (a.port ? ':' + a.port : '') : '');
      const t = Date.parse(a.at);
      const at = t > 0 ? new Date(t).toLocaleString() : '';
      return '<div class="feat-row" role="listitem" style="align-items:flex-start"><div class="feat-main" style="cursor:default;min-width:0">' +
        '<span style="overflow-wrap:anywhere"><span class="sec-chip ' + cls + '">' + esc(what) + '</span> ' +
          (who ? esc(who) + ' → ' : '') + code(where) + '</span>' +
        '<span class="feat-branch" style="overflow-wrap:anywhere">' + esc([at, a.run_id ? 'run ' + a.run_id : ''].filter(Boolean).join(' · ')) + '</span>' +
        (a.reason ? '<div class="sec-hint" style="margin-top:2px;overflow-wrap:anywhere">' + esc(a.reason) + '</div>' : '') +
      '</div></div>';
    }

    // Worth a section at all: something bound, a grant, a session or a log,
    // or a caller who could bind.
    function worthShowing(d) {
      return (d.bindings || []).length || d.grant || (d.sessions || []).length || (d.activity || []).length || d.can_bind;
    }

    function render(d) {
      const sec = section();
      if (!sec) return;
      const keep = document.activeElement && sec.contains(document.activeElement)
        ? (document.activeElement.dataset.id || document.activeElement.id || '') : null;
      shown = d.path;
      view = d;
      sec.style.display = worthShowing(d) ? '' : 'none';
      el('egressMode').textContent = MODE[d.mode] || d.mode || '';
      el('egressModeNote').textContent = (d.note ? d.note + ' ' : '') + (d.mode_note || '');
      const blockers = d.blockers || [];
      const bl = el('egressBlockers');
      bl.style.display = blockers.length ? '' : 'none';
      bl.innerHTML = blockers.map(b => '<div class="feat-note" role="listitem" style="color:var(--red);margin-bottom:4px;overflow-wrap:anywhere">' + esc(b) + '</div>').join('');
      el('egressFacts').innerHTML = facts(d);
      el('egressBindBtn').style.display = d.can_bind && !d.feature ? '' : 'none';

      const bindings = d.bindings || [];
      el('egressBindingsTitle').textContent = bindings.length ? 'Bindings (' + bindings.length + ')' : 'Bindings';
      el('egressBindings').innerHTML = bindings.length ? bindings.map(bindingRow).join('')
        : note(d.can_bind ? 'No credential is bound. Bind one to have the proxy present it on this project’s requests.'
          : 'No credential is bound to this project.');
      const ssh = d.ssh_relay || [];
      el('egressSSHBox').style.display = ssh.length ? '' : 'none';
      el('egressSSH').innerHTML = ssh.map(s => '<div class="feat-row" role="listitem"><div class="feat-main" style="cursor:default;min-width:0">' +
        code(s.host + ':' + s.port) + '<span class="feat-branch">' + esc(s.pin ? 'checked against its ' + s.pin.replace('_', ' ') : 'checked against the credential’s pin') +
        '</span></div></div>').join('');
      const sessions = d.sessions || [];
      el('egressSessions').innerHTML = sessions.length ? sessions.map(sessionRow).join('') : note('No run of this project holds a proxy session now.');
      const act = d.activity || [];
      el('egressActivity').innerHTML = act.length ? act.map(activityRow).join('') : note('Nothing presented or refused yet.');
      if (keep) {
        const to = Array.prototype.find.call(sec.querySelectorAll('button'), b => (b.dataset.id || b.id) === keep);
        (to || el('egressTitle')).focus();
      }
      const dlg = el('egress-bind-overlay');
      if (dlg && dlg.style.display !== 'none') fillSecrets();
    }

    function load(fresh) {
      const idx = h.pidx();
      if (idx === null) {
        hide();
        return Promise.resolve(null);
      }
      if (!fresh && inflight && inflightIdx === idx) return inflight;
      if (shownIdx !== idx || !current()) hide();
      inflightIdx = idx;
      const before = seq;
      const mine = ++reads;
      const p = h.api('/api/projects/' + idx + '/egress').then(d => {
        if (idx !== h.pidx() || mine < drawn) return null;
        if (!d || d.error) {
          hide();
          return null;
        }
        drawn = mine;
        render(seq !== before && last && last.path === d.path ? last : d);
        shownIdx = idx;
        return d;
      }).catch(() => {
        if (mine >= drawn) hide();
        return null;
      });
      inflight = p;
      p.then(() => { if (inflight === p) inflight = null; });
      return p;
    }

    function pushed(d) {
      if (!d || !d.path) return;
      seq++;
      last = d;
      if (d.path === shown && current()) render(d);
    }

    function refresh() {
      if (h.tab() === 'overview' && shown) load(true);
    }

    function stale() {
      if (current()) return false;
      h.toast('The project on screen changed; check the configuration and try again', 'error');
      load(true);
      return true;
    }

    function unbind(btn) {
      if (stale()) return;
      const label = btn.dataset.label || 'this credential';
      if (!window.confirm('Unbind ' + label + '? The egress proxy stops presenting it to this project’s runs ' +
          'at once, those running now included.')) return;
      btn.disabled = true;
      h.apiMethod('DELETE', base() + '/bindings/' + encodeURIComponent(btn.dataset.id)).then(r => {
        if (r && r.error) throw new Error(r.error);
        h.toast('Unbound ' + label, 'success');
        return load(true);
      }).catch(err => {
        if (err && (err.message === '401' || err.message === 'FORBIDDEN')) return;
        h.toast((err && err.message) || 'Could not unbind', 'error');
        load(true);
      }).then(() => { btn.disabled = false; });
    }

    // ── the bind dialog ──

    function dialog() {
      let dlg = el('egress-bind-overlay');
      if (dlg) return dlg;
      const t = document.createElement('div');
      t.innerHTML =
        '<div id="egress-bind-overlay" data-overlay="flex" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:50;align-items:center;justify-content:center">' +
          '<div style="background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:20px;width:600px;max-width:95vw;max-height:88vh;overflow:auto;box-sizing:border-box">' +
            '<h2 id="egBindTitle" style="font-size:15px;font-weight:600;margin-bottom:6px">Bind a proxy-only credential</h2>' +
            '<p class="form-hint" style="margin:0 0 12px">The egress proxy presents it on this project’s requests to ' +
              'the destinations below, and nowhere else. Runs started from now on use it; no run ever receives it.</p>' +
            '<div class="form-group"><label class="form-label" for="egBindSecret">Credential</label>' +
              '<select class="form-select" id="egBindSecret" data-eg-change="pickSecret"></select>' +
              '<div class="sec-hint" id="egBindSecretNote" style="margin-top:4px"></div></div>' +
            '<div class="form-group"><span class="form-label">Destinations</span>' +
              '<div id="egBindDests"></div>' +
              '<button class="btn" type="button" data-eg="addDest">Add destination</button>' +
              '<div class="sec-hint" style="margin-top:6px">A URL: https://api.example.com/v1 (that path and below), ' +
                'https://*.api.example.com (its subdomains), ssh://git.example.com:22. Methods limit an https ' +
                'destination; leave them empty for all.</div></div>' +
            '<div id="egBindError" role="alert" style="display:none;font-size:12px;color:var(--red);margin-bottom:8px;overflow-wrap:anywhere"></div>' +
            '<div class="modal-footer">' +
              '<button class="btn" type="button" data-eg="closeBind">Cancel</button>' +
              '<button class="btn primary" type="button" id="egBindSubmit" data-eg="submitBind">Bind</button>' +
            '</div>' +
          '</div>' +
        '</div>';
      dlg = document.body.appendChild(t.firstChild);
      route(dlg, 'data-eg', 'click');
      route(dlg, 'data-eg-change', 'change');
      route(dlg, 'data-eg-input', 'input');
      dlg.addEventListener('click', e => { if (e.target === dlg) closeBind(); });
      return dlg;
    }

    function bindable() { return (view && view.bindable) || []; }

    function fillSecrets() {
      const pick = el('egBindSecret');
      const was = pick.value;
      const list = bindable();
      pick.innerHTML = list.length
        ? '<option value="">Choose a credential…</option>' + list.map(b =>
          '<option value="' + esc(b.id) + '"' + (b.bound ? ' disabled' : '') + '>' + esc(b.name) + ' · ' +
            esc(b.scheme || '') + (b.personal ? ' · yours' : ' · shared') + (b.bound ? ' · bound here' : '') + '</option>').join('')
        : '<option value="">No proxy-only credential you may bind — store one in Secrets first</option>';
      pick.value = list.some(b => b.id === was && !b.bound) ? was : '';
      pickSecret();
    }

    function chosen() {
      const id = el('egBindSecret').value;
      return bindable().filter(b => b.id === id)[0] || null;
    }

    function pickSecret() {
      const b = chosen();
      const n = el('egBindSecretNote');
      if (!b) { n.textContent = ''; return; }
      const parts = [];
      if (b.protocol === 'ssh') {
        parts.push('An SSH credential: bind ssh:// destinations' +
          ((b.ssh_hosts || []).length ? ', each one of ' + b.ssh_hosts.join(', ') : '') + '.');
      } else {
        parts.push('An HTTP credential: bind https:// destinations' + (b.scheme === 'mtls_client_cert' ? ', host and port alone' : '') + '.');
      }
      if (b.token_endpoint) parts.push('The proxy fetches its tokens from ' + b.token_endpoint + ', which the project’s runs must reach.');
      n.textContent = parts.join(' ');
      // An empty first row is filled with the credential's kind of URL.
      const first = el('egBindDests').querySelector('[data-egd="url"]');
      if (first && !first.value.trim()) {
        first.value = b.protocol === 'ssh' ? 'ssh://' + (((b.ssh_hosts || [])[0] || '').replace(/^\[|\]:\d+$/g, '')) : 'https://';
        destKind(first);
      }
    }

    function destRow(i) {
      return '<div class="eg-dest-row" data-scheme="https" style="border:1px solid var(--border);border-radius:6px;padding:8px;margin-bottom:8px">' +
        '<div style="display:flex;flex-wrap:wrap;gap:8px">' +
          '<input class="form-input" data-egd="url" data-eg-input="destKind" aria-label="Destination ' + (i + 1) + '" ' +
            'placeholder="https://api.example.com/v1" autocomplete="off" spellcheck="false" style="flex:1 1 220px;min-width:0">' +
          '<button class="btn" type="button" data-eg="removeDest" aria-label="Remove destination ' + (i + 1) + '">Remove</button>' +
        '</div>' +
        '<div class="eg-opt-web" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:6px">' +
          '<input class="form-input" data-egd="methods" aria-label="Methods for destination ' + (i + 1) + '" ' +
            'placeholder="Methods, e.g. GET, POST (all when empty)" autocomplete="off" style="flex:1 1 200px;min-width:0">' +
          '<label class="sec-own-opt" style="margin:0"><input type="checkbox" data-egd="websocket"><span>WebSocket upgrades</span></label>' +
        '</div>' +
        '<div class="eg-opt-http" style="display:none;margin-top:6px">' +
          '<label class="sec-own-opt" style="margin:0"><input type="checkbox" data-egd="cleartext"><span>Present it over plain HTTP, ' +
            'where every hop between the hub and the server can read it</span></label>' +
        '</div>' +
        '<div class="eg-opt-ssh" style="display:none;margin-top:6px">' +
          '<label class="sec-own-opt" style="margin:0"><input type="checkbox" data-egd="commands"><span>Commands beyond git’s own (a shell, sftp)</span></label>' +
          '<label class="sec-own-opt" style="margin:0"><input type="checkbox" data-egd="agent_forwarding"><span>Agent forwarding</span></label>' +
          '<label class="sec-own-opt" style="margin:0"><input type="checkbox" data-egd="x11_forwarding"><span>X11 forwarding</span></label>' +
          '<label class="sec-own-opt" style="margin:0"><input type="checkbox" data-egd="port_forwarding"><span>Port forwarding</span></label>' +
          '<input class="form-input" data-egd="branches" aria-label="Branches for destination ' + (i + 1) + '" ' +
            'placeholder="Branches a push may update, e.g. feature/* (any the git proxy allows when empty)" autocomplete="off" style="margin-top:6px;width:100%;box-sizing:border-box">' +
        '</div>' +
      '</div>';
    }

    // destKind shows the options that apply to what a row's URL names.
    function destKind(input) {
      const row = input.closest('.eg-dest-row');
      if (!row) return;
      const v = input.value.trim().toLowerCase();
      const scheme = v.indexOf('ssh://') === 0 ? 'ssh' : v.indexOf('http://') === 0 ? 'http' : 'https';
      row.dataset.scheme = scheme;
      row.querySelector('.eg-opt-web').style.display = scheme === 'ssh' ? 'none' : 'flex';
      row.querySelector('.eg-opt-http').style.display = scheme === 'http' ? '' : 'none';
      row.querySelector('.eg-opt-ssh').style.display = scheme === 'ssh' ? '' : 'none';
    }

    function addDest() {
      const list = el('egBindDests');
      const n = list.querySelectorAll('.eg-dest-row').length;
      if (n >= 32) { h.toast('A binding names at most 32 destinations', 'error'); return; }
      const t = document.createElement('div');
      t.innerHTML = destRow(n);
      list.appendChild(t.firstChild);
      const urls = list.querySelectorAll('[data-egd="url"]');
      urls[urls.length - 1].focus();
    }

    function removeDest(btn) {
      const row = btn.closest('.eg-dest-row');
      const list = el('egBindDests');
      if (!row) return;
      if (list.querySelectorAll('.eg-dest-row').length <= 1) {
        row.querySelectorAll('input').forEach(i => { if (i.type === 'checkbox') i.checked = false; else i.value = ''; });
        destKind(row.querySelector('[data-egd="url"]'));
        return;
      }
      row.remove();
    }

    function bindError(msg) {
      const e = el('egBindError');
      e.textContent = msg || '';
      e.style.display = msg ? '' : 'none';
    }

    function openBind() {
      if (stale()) return;
      dialog();
      const dlg = el('egress-bind-overlay');
      el('egBindDests').innerHTML = destRow(0);
      bindError('');
      fillSecrets();
      window.openOverlay(dlg, {dismiss: closeBind, focus: '#egBindSecret'});
    }

    function closeBind() {
      const dlg = el('egress-bind-overlay');
      if (dlg) window.closeOverlay(dlg);
    }

    // destinations reads the rows into what the hub takes.
    function destinations() {
      const out = [];
      el('egBindDests').querySelectorAll('.eg-dest-row').forEach(row => {
        const get = k => row.querySelector('[data-egd="' + k + '"]');
        const url = get('url').value.trim();
        if (!url || /^(https?|ssh):\/\/$/i.test(url)) return;
        const d = {url};
        const scheme = row.dataset.scheme;
        if (scheme !== 'ssh') {
          const methods = get('methods').value.split(/[\s,]+/).map(m => m.trim().toUpperCase()).filter(Boolean);
          if (methods.length) d.methods = methods;
          if (get('websocket').checked) d.websocket = true;
        }
        if (scheme === 'http' && get('cleartext').checked) d.cleartext = true;
        if (scheme === 'ssh') {
          ['commands', 'agent_forwarding', 'x11_forwarding', 'port_forwarding'].forEach(k => { if (get(k).checked) d[k] = true; });
          const br = get('branches').value.split(/[\s,]+/).map(x => x.trim()).filter(Boolean);
          if (br.length) d.branches = br;
        }
        out.push(d);
      });
      return out;
    }

    function submitBind() {
      if (stale()) { closeBind(); return; }
      const b = chosen();
      if (!b) { bindError('Choose the credential to bind.'); el('egBindSecret').focus(); return; }
      const dests = destinations();
      if (!dests.length) { bindError('Name at least one destination.'); return; }
      bindError('');
      const btn = el('egBindSubmit');
      btn.disabled = true;
      h.api(base() + '/bindings', {secret: b.id, destinations: dests, path: shown}).then(r => {
        if (!r || r.error) throw new Error((r && r.error) || 'the hub answered nothing');
        closeBind();
        h.toast('Bound ' + b.name, 'success');
        return load(true);
      }).catch(err => {
        if (err && err.message === '401') return;
        if (err && err.message === 'FORBIDDEN') { closeBind(); return; }
        bindError((err && err.message) || 'Could not bind it');
      }).then(() => { btn.disabled = false; });
    }

    const ACTS = {
      openBind, closeBind, addDest, removeDest, submitBind, unbind, pickSecret,
      destKind: input => destKind(input),
    };

    return {load, pushed, refresh};
  };
})();
