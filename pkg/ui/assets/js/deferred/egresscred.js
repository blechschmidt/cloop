// ── Proxy-only credential form (Task 20542) ──────────────────────────────────
//
// The Secrets tab's "Injected by egress proxy" secret type: an egress_credential,
// which the hub's egress proxy presents on a run's requests to the destinations
// a project binds it to, and which no sandbox ever receives. Its payload is a
// typed document (pkg/secretbroker/egresscred.go) naming one scheme and that
// scheme's fields, so the form is one set of fields per scheme rather than a
// payload box: the person types a token or a key, never JSON.
//
// The values are write-only. This form sends them once, in the body of the
// Store secret request, and wipes them when that succeeds or the dialog
// closes; no answer from the hub carries one back — the list shows a
// fingerprint and when the value last changed.
//
// SSH schemes need the server's host key. "Fetch from server" asks the hub to
// read the keys a server offers (POST /api/egress/ssh-host-keys): the hub, not
// the browser, because it is the hub's egress proxy that will connect there.
// Each key comes with its fingerprint, and only the ones the person ticks as
// compared with what the server's operator publishes are used.
//
// A sub-panel of deferred/secrets.js, which carries this script's URL: the
// page names it nowhere, and only a person choosing the type fetches it. It
// runs outside the dashboard's IIFE and puts only its factory on window. Its
// controls are data-ec attributes routed by its own listeners, so the Secrets
// dialog's data-act routing never sees them.
(function () {
  'use strict';

  window.cloopEgresscredPanel = function (h) {
    const esc = h.esc;
    let box = null;
    let fetched = [];
    // fetchedFrom says which server the keys on screen came from, and
    // fetching that a fetch is under way: Enter in the host field must not
    // start a second one whose answer could land under the first's name.
    let fetchedFrom = '';
    let fetching = false;

    // The schemes, in the order the documentation lists them, with the
    // fields each takes: [field, label, type, hint]. A type ending in ? is
    // optional. secret and secretarea are values the proxy presents and the
    // page never shows again.
    const SCHEMES = {
      bearer: {label: 'Bearer token', fields: [['token', 'Token', 'secret', 'Sent as Authorization: Bearer …']]},
      basic: {label: 'Basic (username and password)', fields: [
        ['username', 'Username', 'text'], ['password', 'Password', 'secret']]},
      header: {label: 'Custom headers', pairs: ['headers', 'Header', 'X-Api-Key', 16]},
      query: {label: 'Query parameters', pairs: ['params', 'Parameter', 'api_key', 8]},
      cookie: {label: 'Cookies', pairs: ['cookies', 'Cookie', 'session', 16]},
      digest: {label: 'Digest (username and password)', fields: [
        ['username', 'Username', 'text'], ['password', 'Password', 'secret']]},
      oauth2_client_credentials: {label: 'OAuth 2.0 client credentials', fields: [
        ['token_url', 'Token endpoint', 'text', 'https://auth.example.com/oauth/token'],
        ['client_id', 'Client ID', 'text'], ['client_secret', 'Client secret', 'secret'],
        ['scopes', 'Scopes', 'list?', 'Space- or comma-separated'], ['audience', 'Audience', 'text?'],
        ['client_auth', 'Client authentication', 'select:basic=HTTP Basic (client_secret_basic),post=In the body (client_secret_post)']]},
      oauth2_refresh_token: {label: 'OAuth 2.0 refresh token', fields: [
        ['token_url', 'Token endpoint', 'text', 'https://auth.example.com/oauth/token'],
        ['client_id', 'Client ID', 'text'], ['refresh_token', 'Refresh token', 'secret'],
        ['client_secret', 'Client secret', 'secret?', 'For a confidential client'],
        ['scopes', 'Scopes', 'list?', 'Space- or comma-separated'],
        ['client_auth', 'Client authentication', 'select:=Default (none without a secret, Basic with one),none=None (a public client),basic=HTTP Basic,post=In the body']]},
      aws_sigv4: {label: 'AWS Signature Version 4', fields: [
        ['access_key_id', 'Access key ID', 'text'], ['secret_access_key', 'Secret access key', 'secret'],
        ['session_token', 'Session token', 'secret?', 'For temporary credentials'],
        ['region', 'Region', 'text', 'eu-central-1'], ['service', 'Service', 'text', 's3'],
        ['unsigned_payload', 'Sign with UNSIGNED-PAYLOAD (S3 uploads larger than the proxy holds)', 'check']]},
      mtls_client_cert: {label: 'TLS client certificate (mTLS)', fields: [
        ['certificate', 'Client certificate (PEM, the leaf first)', 'area', '-----BEGIN CERTIFICATE-----'],
        ['private_key', 'Its private key (PEM, unencrypted)', 'secretarea', '-----BEGIN PRIVATE KEY-----']]},
      ssh_private_key: {label: 'SSH private key', ssh: true, fields: [
        ['username', 'Username', 'text', 'git'], ['private_key', 'Private key', 'secretarea', '-----BEGIN OPENSSH PRIVATE KEY-----'],
        ['passphrase', 'Passphrase', 'secret?', 'Only if the key is encrypted']]},
      ssh_password: {label: 'SSH password', ssh: true, fields: [
        ['username', 'Username', 'text'], ['password', 'Password', 'secret']]},
      ssh_certificate: {label: 'SSH certificate', ssh: true, fields: [
        ['username', 'Username', 'text'],
        ['certificate', 'User certificate', 'area', 'ssh-ed25519-cert-v01@openssh.com AAAA…'],
        ['private_key', 'Its private key', 'secretarea', '-----BEGIN OPENSSH PRIVATE KEY-----'],
        ['passphrase', 'Passphrase', 'secret?', 'Only if the key is encrypted']]},
    };
    const HTTPS = ['bearer', 'basic', 'header', 'query', 'cookie', 'digest', 'oauth2_client_credentials',
      'oauth2_refresh_token', 'aws_sigv4', 'mtls_client_cert'];
    const SSH = ['ssh_private_key', 'ssh_password', 'ssh_certificate'];

    function el(id) { return document.getElementById(id); }
    function q(sel) { return box ? box.querySelector(sel) : null; }

    function options(list) {
      return list.map(s => '<option value="' + s + '">' + esc(SCHEMES[s].label) + '</option>').join('');
    }

    // The form's frame, drawn once into the dialog's box.
    function frame() {
      return '<p class="form-hint" style="margin:0 0 12px">The hub’s egress proxy presents this credential on a ' +
          'run’s requests to the destinations a project binds it to. No sandbox receives it, and nothing shows ' +
          'it again: the list shows its fingerprint and when it last changed.</p>' +
        '<div class="form-group">' +
          '<label class="form-label" for="ecScheme">How it authenticates</label>' +
          '<select class="form-select" id="ecScheme" data-ec-change="scheme">' +
            '<optgroup label="HTTPS destinations">' + options(HTTPS) + '</optgroup>' +
            '<optgroup label="SSH destinations">' + options(SSH) + '</optgroup>' +
          '</select>' +
        '</div>' +
        '<div id="ecFields"></div>' +
        '<details id="ecCaBox" class="form-group" style="margin-top:4px">' +
          '<summary class="form-label" style="cursor:pointer">The destination uses a private CA</summary>' +
          '<textarea class="form-input" id="ecServerCa" rows="3" spellcheck="false" autocomplete="off" ' +
            'style="font-family:var(--mono,monospace);font-size:12px;margin-top:6px" ' +
            'placeholder="-----BEGIN CERTIFICATE-----"></textarea>' +
          '<div class="sec-hint" style="margin-top:4px">PEM certificates the proxy verifies the destination ' +
            'against instead of the public roots.</div>' +
        '</details>' +
        '<div id="ecPin" style="display:none">' +
          '<div class="form-group">' +
            '<span class="form-label">How the proxy checks the server</span>' +
            '<label class="sec-own-opt"><input type="radio" name="ecPinMode" id="ecPinKnown" value="known_hosts" ' +
              'data-ec-change="pinMode" checked><span><strong>known_hosts entries</strong> &mdash; one or more ' +
              'servers and their keys; every SSH destination you bind must be one of them.</span></label>' +
            '<label class="sec-own-opt"><input type="radio" name="ecPinMode" id="ecPinKey" value="host_key" ' +
              'data-ec-change="pinMode"><span><strong>One host key</strong> &mdash; every destination must ' +
              'present this key.</span></label>' +
            '<textarea class="form-input" id="ecKnownHosts" rows="3" spellcheck="false" autocomplete="off" ' +
              'aria-label="known_hosts entries" style="font-family:var(--mono,monospace);font-size:12px" ' +
              'placeholder="git.example.com ssh-ed25519 AAAA…"></textarea>' +
            '<input class="form-input" id="ecHostKey" spellcheck="false" autocomplete="off" aria-label="Host key" ' +
              'style="display:none;font-family:var(--mono,monospace);font-size:12px" ' +
              'placeholder="ssh-ed25519 AAAA… or SHA256:…">' +
          '</div>' +
          '<div class="form-group">' +
            '<span class="form-label">Fetch from the server</span>' +
            '<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center">' +
              '<input class="form-input" id="ecFetchHost" placeholder="git.example.com" aria-label="SSH server" ' +
                'autocomplete="off" spellcheck="false" style="flex:3 1 160px;min-width:0" data-ec-enter="fetch">' +
              '<input class="form-input" id="ecFetchPort" type="number" min="1" max="65535" value="22" ' +
                'aria-label="Port" style="flex:0 1 80px;min-width:64px" data-ec-enter="fetch">' +
              '<button class="btn" type="button" id="ecFetchBtn" data-ec="fetch">Fetch keys</button>' +
            '</div>' +
            '<div id="ecFetched" style="margin-top:8px"></div>' +
          '</div>' +
        '</div>';
    }

    function field(f) {
      const [name, label, type, hint] = f;
      const id = 'ecF_' + name;
      const optional = /\?$/.test(type);
      const t = type.replace(/\?$/, '');
      const lbl = '<label class="form-label" for="' + id + '">' + esc(label) + (optional ? ' <span class="sec-count">(optional)</span>' : '') + '</label>';
      const ph = hint && t !== 'list' && t !== 'secret' ? ' placeholder="' + esc(hint) + '"' : '';
      const note = hint && (t === 'list' || t === 'secret') ? '<div class="sec-hint" style="margin-top:4px">' + esc(hint) + '</div>' : '';
      const attrs = ' id="' + id + '" data-ec-field="' + name + '" data-ec-type="' + t + '"' + (optional ? ' data-ec-optional="1"' : '');
      if (t === 'check') {
        return '<div class="form-group"><label class="sec-own-opt"><input type="checkbox"' + attrs + '><span>' +
          esc(label) + '</span></label></div>';
      }
      if (t.indexOf('select:') === 0) {
        const opts = t.slice(7).split(',').map(o => {
          const [v, l] = o.split('=');
          return '<option value="' + esc(v) + '">' + esc(l || v) + '</option>';
        }).join('');
        return '<div class="form-group">' + lbl + '<select class="form-select"' + attrs.replace(' data-ec-type="' + t + '"', ' data-ec-type="select"') + '>' + opts + '</select></div>';
      }
      if (t === 'area' || t === 'secretarea') {
        return '<div class="form-group">' + lbl + '<textarea class="form-input" rows="4" spellcheck="false" ' +
          'autocomplete="off" style="font-family:var(--mono,monospace);font-size:12px"' + attrs + ph + '></textarea>' + note + '</div>';
      }
      const kind = t === 'secret' ? 'password' : 'text';
      const ac = t === 'secret' ? 'new-password' : 'off';
      return '<div class="form-group">' + lbl + '<input class="form-input" type="' + kind + '" autocomplete="' + ac +
        '" spellcheck="false"' + attrs + ph + '>' + note + '</div>';
    }

    function pairRow(p, i) {
      const [, what, ph] = p;
      return '<div class="ec-pair" style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:8px">' +
        '<input class="form-input" data-ec-pair="name" aria-label="' + esc(what) + ' name ' + (i + 1) + '" ' +
          'placeholder="' + esc(ph) + '" autocomplete="off" spellcheck="false" style="flex:1 1 120px;min-width:0">' +
        '<input class="form-input" type="password" data-ec-pair="value" aria-label="' + esc(what) + ' value ' + (i + 1) + '" ' +
          'placeholder="value" autocomplete="new-password" spellcheck="false" style="flex:2 1 160px;min-width:0">' +
        '<button class="btn" type="button" data-ec="removePair" aria-label="Remove ' + esc(what.toLowerCase()) + ' ' + (i + 1) + '">Remove</button>' +
      '</div>';
    }

    function pairs(p) {
      return '<div class="form-group"><span class="form-label">' + esc(p[1]) + 's</span>' +
        '<div id="ecPairs">' + pairRow(p, 0) + '</div>' +
        '<button class="btn" type="button" data-ec="addPair">Add ' + esc(p[1].toLowerCase()) + '</button></div>';
    }

    function scheme() { const s = el('ecScheme'); return s ? s.value : 'bearer'; }

    // drawFields redraws the chosen scheme's fields. What was typed for
    // another scheme is dropped with its fields: nothing is carried across.
    function drawFields() {
      const s = SCHEMES[scheme()] || SCHEMES.bearer;
      el('ecFields').innerHTML = s.pairs ? pairs(s.pairs) : s.fields.map(field).join('');
      el('ecPin').style.display = s.ssh ? '' : 'none';
      el('ecCaBox').style.display = s.ssh ? 'none' : '';
    }

    function pinMode() {
      const key = el('ecPinKey') && el('ecPinKey').checked;
      el('ecKnownHosts').style.display = key ? 'none' : '';
      el('ecHostKey').style.display = key ? '' : 'none';
      drawFetched();
    }

    function addPair() {
      const p = (SCHEMES[scheme()] || {}).pairs;
      const list = el('ecPairs');
      if (!p || !list) return;
      const n = list.querySelectorAll('.ec-pair').length;
      if (n >= p[3]) { h.toast('At most ' + p[3] + ' ' + p[1].toLowerCase() + 's', 'err'); return; }
      const t = document.createElement('div');
      t.innerHTML = pairRow(p, n);
      list.appendChild(t.firstChild);
      const last = list.querySelectorAll('[data-ec-pair="name"]');
      if (last.length) last[last.length - 1].focus();
    }

    function removePair(btn) {
      const row = btn.closest('.ec-pair');
      const list = el('ecPairs');
      if (!row || !list) return;
      if (list.querySelectorAll('.ec-pair').length <= 1) {
        row.querySelectorAll('input').forEach(i => { i.value = ''; });
        return;
      }
      row.remove();
    }

    // ── fetch and confirm a server's host keys ──

    function drawFetched(note) {
      const out = el('ecFetched');
      if (!out) return;
      if (!fetched.length) { out.innerHTML = note ? '<div class="sec-hint">' + esc(note) + '</div>' : ''; return; }
      const one = el('ecPinKey') && el('ecPinKey').checked;
      out.innerHTML =
        '<div class="sec-hint" style="margin-bottom:6px;overflow-wrap:anywhere">Compare each fingerprint with the one ' +
          'the server’s operator publishes before you tick it: these are the keys ' + esc(fetchedFrom) +
          ' offered the hub just now.</div>' +
        fetched.map((k, i) =>
          '<label class="sec-own-opt" style="align-items:flex-start">' +
            '<input type="checkbox" data-ec-key="' + i + '" data-ec-change="keyTicked">' +
            '<span><code>' + esc(k.type) + '</code> <code class="ec-fp" style="overflow-wrap:anywhere">' +
              esc(k.fingerprint) + '</code></span></label>').join('') +
        '<button class="btn" type="button" id="ecUseKeys" data-ec="useKeys" disabled>' +
          (one ? 'Use the key I compared' : 'Use the keys I compared') + '</button>';
    }

    function fetchKeys() {
      if (fetching) return;
      const host = (el('ecFetchHost').value || '').trim();
      const port = parseInt(el('ecFetchPort').value, 10) || 22;
      if (!host) { h.toast('Name the SSH server to fetch its keys from', 'err'); el('ecFetchHost').focus(); return; }
      const btn = el('ecFetchBtn');
      btn.disabled = true;
      fetching = true;
      fetched = [];
      drawFetched('Fetching ' + host + '’s keys…');
      h.api('/api/egress/ssh-host-keys', {host, port}).then(d => {
        if (!d || d.error) throw new Error((d && d.error) || 'the hub answered nothing');
        fetched = Array.isArray(d.keys) ? d.keys : [];
        fetchedFrom = (d.port && d.port !== 22 ? '[' + d.host + ']:' + d.port : d.host) + (d.address ? ' (' + d.address + ')' : '');
        drawFetched(fetched.length ? '' : 'The server offered no key the hub reads.');
      }).catch(err => {
        fetched = [];
        drawFetched('Could not fetch the keys: ' + ((err && err.message) || String(err)));
      }).then(() => { btn.disabled = false; fetching = false; });
    }

    function ticked() {
      return Array.from(box.querySelectorAll('[data-ec-key]')).filter(c => c.checked).map(c => fetched[+c.dataset.ecKey]).filter(Boolean);
    }

    function keyTicked() {
      const use = el('ecUseKeys');
      if (use) use.disabled = !ticked().length;
    }

    function useKeys() {
      const keys = ticked();
      if (!keys.length) return;
      if (el('ecPinKey').checked) {
        if (keys.length > 1) { h.toast('A host key pin is one key: tick one, or use known_hosts entries', 'err'); return; }
        const line = keys[0].known_hosts.split(' ').slice(1).join(' ');
        el('ecHostKey').value = line;
      } else {
        const ta = el('ecKnownHosts');
        const have = ta.value.split('\n').map(l => l.trim()).filter(Boolean);
        keys.forEach(k => { if (have.indexOf(k.known_hosts) < 0) have.push(k.known_hosts); });
        ta.value = have.join('\n');
      }
      fetched = [];
      drawFetched('Added. The server’s keys are pinned when you store the secret.');
    }

    // ── the document ──

    // collect builds the credential document from the form, or says what is
    // missing. It reads the values and sends them nowhere: the caller puts the
    // document in the Store secret request.
    function collect() {
      const s = scheme();
      const spec = SCHEMES[s];
      if (!spec) return {error: 'Choose how the credential authenticates.'};
      const obj = {};
      if (spec.pairs) {
        const list = [];
        box.querySelectorAll('.ec-pair').forEach(row => {
          const name = row.querySelector('[data-ec-pair="name"]').value.trim();
          const value = row.querySelector('[data-ec-pair="value"]').value;
          if (!name && !value) return;
          list.push({name, value});
        });
        if (!list.length) return {error: 'Add at least one ' + spec.pairs[1].toLowerCase() + '.'};
        for (const p of list) {
          if (!p.name) return {error: 'Every ' + spec.pairs[1].toLowerCase() + ' needs a name.'};
          if (!p.value) return {error: spec.pairs[1] + ' ' + p.name + ' needs a value.'};
        }
        obj[spec.pairs[0]] = list;
      } else {
        for (const f of spec.fields) {
          const [name, label] = f;
          const input = q('[data-ec-field="' + name + '"]');
          if (!input) continue;
          const t = input.dataset.ecType;
          const optional = input.dataset.ecOptional === '1';
          if (t === 'check') { if (input.checked) obj[name] = true; continue; }
          let v = input.value || '';
          if (t === 'text' || t === 'select') v = v.trim();
          if (t === 'list') {
            const list = v.split(/[\s,]+/).map(x => x.trim()).filter(Boolean);
            if (list.length) obj[name] = list;
            else if (!optional) return {error: label + ' is required.'};
            continue;
          }
          if (!v.trim()) {
            if (optional || t === 'select') continue;
            return {error: label + ' is required.'};
          }
          obj[name] = v;
        }
      }
      if (spec.ssh) {
        if (el('ecPinKey').checked) {
          const k = el('ecHostKey').value.trim();
          if (!k) return {error: 'Give the server’s host key, or fetch it.'};
          obj.host_key = k;
        } else {
          const kh = el('ecKnownHosts').value.trim();
          if (!kh) return {error: 'Give the servers’ known_hosts entries, or fetch them.'};
          obj.known_hosts = kh;
        }
      }
      const doc = {scheme: s};
      doc[s] = obj;
      const ca = (el('ecServerCa') || {}).value || '';
      if (!spec.ssh && ca.trim()) doc.server_ca = ca.trim();
      return {doc};
    }

    // clear wipes every value the form holds.
    function clear() {
      if (!box) return;
      box.querySelectorAll('input, textarea').forEach(i => {
        if (i.type === 'checkbox' || i.type === 'radio') return;
        i.value = '';
      });
      const port = el('ecFetchPort');
      if (port) port.value = '22';
      fetched = [];
      if (el('ecFields')) { el('ecScheme').value = 'bearer'; drawFields(); }
      if (el('ecPinKnown')) { el('ecPinKnown').checked = true; pinMode(); }
      drawFetched();
    }

    // show draws the form into into, once, and shows it.
    function show(into) {
      if (box !== into) {
        box = into;
        box.innerHTML = frame();
        const route = (attr, e) => {
          const t = e.target.closest ? e.target.closest('[' + attr + ']') : null;
          if (!t || !box.contains(t)) return;
          const fn = ACTS[t.getAttribute(attr)];
          if (fn) fn(t, e);
        };
        box.addEventListener('click', e => route('data-ec', e));
        box.addEventListener('change', e => route('data-ec-change', e));
        box.addEventListener('keydown', e => {
          if (e.key !== 'Enter' || e.isComposing) return;
          const t = e.target.closest ? e.target.closest('[data-ec-enter]') : null;
          if (!t) return;
          e.preventDefault();
          e.stopPropagation();
          const fn = ACTS[t.getAttribute('data-ec-enter')];
          if (fn) fn(t, e);
        });
        drawFields();
        pinMode();
      }
      box.style.display = '';
      return api;
    }

    const ACTS = {
      scheme: drawFields, pinMode, addPair, removePair, fetch: fetchKeys, keyTicked, useKeys,
    };
    const api = {show, collect, clear, schemes: () => Object.keys(SCHEMES)};
    return api;
  };
})();
