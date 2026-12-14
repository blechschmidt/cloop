// ── OpenRouter in the dashboard (Task 20551) ────────────────────────────────
//
// Three things, fetched together the first time a page needs one of them:
//
//   - the model picker. A select cannot search OpenRouter's ~470 models, so
//     while a model select's provider is openrouter an input with a listbox
//     (the ARIA combobox pattern) stands in its place, filled from the hub's
//     catalog route. The select stays the value's home: picking a model, or
//     typing a slug, sets it, so the dialog saves what it always read. When
//     the catalog cannot be had the input is a plain slug field and says why.
//   - the catalog's prices, handed to the bundle's cost estimate (orPrices).
//   - the credit and rate limit of the person's own key, in the Overview of an
//     OpenRouter project and on the Budget tab: read when a view first shows
//     them, then pushed by the hub once a minute (openrouter_key), never
//     polled.
//
// It runs outside the dashboard's IIFE and puts nothing on window but its
// factory; its controls are wired here with listeners, never inline handlers.
(function () {
  'use strict';

  window.cloopOpenrouterPanel = function (h) {
    const {api, esc} = h;
    // The catalog, once loaded: {models, fetched_at, stale, error}; or the
    // reason it could not be.
    let cat = null, catErr = '', catAt = 0, catLoading = null, catFailAt = 0;
    // A catalog older than this is asked for again: the hub keeps it an hour.
    const CAT_AGE_MS = 10 * 60 * 1000;
    // At most this many matches are listed; the rest are a search away.
    const MAX_SHOWN = 60;
    const SLUG = /^~?[A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9][A-Za-z0-9._-]*(:[A-Za-z0-9][A-Za-z0-9._-]*)*$/;
    // The key's figures, the views showing them, and whether one waits on
    // the permissions /api/me has not yet reported.
    let keyView = null, keyAsked = 0, waitingPerms = false;
    const keyBoxes = new Set();

    styles();

    function styles() {
      if (document.getElementById('orStyle')) return;
      const st = document.createElement('style');
      st.id = 'orStyle';
      st.textContent =
        '.or-pick{min-width:0}' +
        '.or-list{position:relative;margin-top:4px;max-height:min(240px,38vh);overflow-y:auto;border:1px solid var(--border);' +
          'border-radius:var(--radius);background:var(--bg)}' +
        '.or-opt{padding:6px 10px;cursor:pointer;display:flex;flex-direction:column;gap:2px;' +
          'border-bottom:1px solid var(--border);min-width:0}' +
        '.or-opt:last-child{border-bottom:0}' +
        '.or-opt[aria-selected="true"]{background:var(--hover-bg);box-shadow:inset 3px 0 0 var(--accent)}' +
        '.or-opt:hover{background:var(--hover-bg)}' +
        '.or-slug{font-family:var(--mono,monospace);font-size:12px;overflow-wrap:anywhere}' +
        '.or-meta,.or-hint{font-size:11.5px;color:var(--muted);overflow-wrap:anywhere}' +
        '.or-hint{margin-top:4px}' +
        '.or-none{padding:8px 10px;font-size:12px;color:var(--muted)}' +
        '.or-key{display:flex;flex-direction:column;gap:10px;font-size:12px}' +
        '.or-row{display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap}' +
        '.or-bar{background:var(--border);border-radius:4px;height:6px;overflow:hidden;margin-top:3px}' +
        '.or-bar>div{height:100%}' +
        '.or-warn{padding:8px;border-radius:4px;border:1px solid var(--yellow);overflow-wrap:anywhere}';
      document.head.appendChild(st);
    }

    // ── the catalog ─────────────────────────────────────────────────────────

    // A project's pickers read the project's route, which wants config.write
    // on it; the New project dialog's reads the hub's, which wants
    // project.write. Asked only of someone who holds it, so the person who
    // cannot is shown a slug field rather than a refusal.
    function mayRead(isNew) {
      return isNew ? h.canGlobal('project.write') : h.can('config.write');
    }

    function loadCatalog(isNew) {
      if (cat && Date.now() - catAt < CAT_AGE_MS) return Promise.resolve(cat);
      if (catLoading) return catLoading;
      // A failed read is not tried again for a minute, however often a
      // render asks: the hub rests OpenRouter as long after a failure.
      if (!cat && catErr && Date.now() - catFailAt < 60000) return Promise.resolve(null);
      if (!mayRead(isNew)) {
        catErr = 'you may not change this model';
        return Promise.resolve(null);
      }
      const url = isNew ? '/api/projects/new/openrouter-models' : h.pUrl('/api/openrouter/models');
      catLoading = api(url).then(d => {
        if (!d || d.error || !Array.isArray(d.models)) throw new Error((d && d.error) || 'no catalog in the answer');
        cat = d; catAt = Date.now(); catErr = '';
        feedPrices();
        return cat;
      }).catch(e => {
        catErr = (e && e.message) || String(e);
        catFailAt = Date.now();
        return null;
      }).finally(() => { catLoading = null; });
      return catLoading;
    }

    // feedPrices hands the catalog's prices to the bundle's cost estimate.
    function feedPrices() {
      const m = {};
      (cat.models || []).forEach(x => {
        if (typeof x.prompt_per_mtok === 'number' && typeof x.completion_per_mtok === 'number') {
          m[x.slug] = [x.prompt_per_mtok, x.completion_per_mtok];
        }
      });
      h.orPrices(m);
    }

    // money is a price, as short as it reads: $4, $0.1, $0.075.
    function money(v) {
      if (typeof v !== 'number') return '';
      if (v === 0) return '$0';
      return '$' + (v >= 1000 ? v.toFixed(0) : v >= 1 ? +v.toFixed(2) : +v.toPrecision(2));
    }

    // usd is an amount of credit, to the cent: $187.25.
    function usd(v) {
      return typeof v === 'number' ? '$' + v.toFixed(2) : '';
    }

    function tokens(n) {
      if (!n) return '';
      if (n >= 1e6) return +(n / 1e6).toFixed(n % 1e6 ? 2 : 0) + 'M';
      if (n >= 1e3) return Math.round(n / 1e3) + 'K';
      return String(n);
    }

    // describe is a model's line under its slug: name, context, prices.
    function describe(m) {
      const parts = [];
      if (m.name && m.name !== m.slug) parts.push(m.name);
      if (m.context_length) parts.push(tokens(m.context_length) + ' context');
      if (typeof m.prompt_per_mtok === 'number' && typeof m.completion_per_mtok === 'number') {
        parts.push(m.prompt_per_mtok === 0 && m.completion_per_mtok === 0 ? 'free'
          : money(m.prompt_per_mtok) + ' in / ' + money(m.completion_per_mtok) + ' out per M tokens');
      } else {
        parts.push('price varies');
      }
      return parts.join(' · ');
    }

    // matches ranks the catalog against q: a slug that starts with it, then a
    // name, then either containing every word of it.
    function matches(q) {
      const models = (cat && cat.models) || [];
      q = q.trim().toLowerCase();
      if (!q) return models.slice(0, MAX_SHOWN);
      const words = q.split(/\s+/);
      const scored = [];
      models.forEach((m, i) => {
        const slug = m.slug.toLowerCase(), name = (m.name || '').toLowerCase();
        const tail = slug.slice(slug.indexOf('/') + 1);
        let score;
        if (slug === q) score = 0;
        else if (slug.startsWith(q) || tail.startsWith(q)) score = 1;
        else if (name.startsWith(q)) score = 2;
        else if (words.every(w => slug.includes(w) || name.includes(w))) score = 3;
        else return;
        scored.push([score, i, m]);
      });
      scored.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
      return scored.slice(0, MAX_SHOWN).map(x => x[2]);
    }

    function bySlug(slug) {
      return ((cat && cat.models) || []).find(m => m.slug === slug);
    }

    // ── the picker ──────────────────────────────────────────────────────────

    const pickers = {};

    // pick gives the model field id the picker: a select is stood in for by
    // an input, which then holds pre; a text input is searched from as it
    // is, keeping its value and its focus. A field that has the picker
    // already only takes pre. A field not on the page is left alone.
    function pick(id, pre, isNew) {
      const el = document.getElementById(id);
      if (!el || !el.parentNode) return;
      let p = pickers[id];
      if (!p || !p.box.isConnected) p = pickers[id] = build(el, !!isNew);
      if (p.sel) {
        setValue(p, pre || '');
        p.input.value = pre || '';
      }
      const loading = loadCatalog(p.isNew);
      hint(p);
      loading.then(() => { hint(p); if (p.open) list(p); });
      if (!p.sel && document.activeElement === p.input) show(p);
    }

    // unpick takes the picker away, and shows a select it stood in for.
    function unpick(id) {
      const p = pickers[id];
      if (!p) return;
      if (p.sel) {
        p.box.remove();
        p.sel.style.display = '';
        if (p.layout) {
          p.layout.row.style.flexWrap = p.layout.wrap;
          p.layout.group.style.flex = p.layout.flex;
        }
      } else {
        p.listEl.remove();
        p.hintEl.remove();
      }
      delete pickers[id];
    }

    function build(el, isNew) {
      const listID = el.id + 'OrList';
      const sel = el.tagName === 'SELECT' ? el : null;
      const box = document.createElement('div');
      box.className = 'or-pick';
      box.innerHTML = (sel ? '<input class="form-input" type="text" maxlength="200" ' +
          'placeholder="Search OpenRouter models, or type a slug">' : '') +
        '<div class="or-list" role="listbox" id="' + listID + '" aria-label="OpenRouter models" hidden></div>' +
        '<div class="or-hint" id="' + listID + 'Hint"></div>';
      let input = el;
      let layout = null;
      if (sel) {
        sel.style.display = 'none';
        el.parentNode.insertBefore(box, el.nextSibling);
        input = box.querySelector('input');
        // Side by side with the provider, the list would have half a
        // dialog; it takes the whole row while it stands in.
        const group = sel.closest('.form-group'), row = group && group.parentNode;
        if (row && row.classList.contains('form-row')) {
          layout = {row, group, wrap: row.style.flexWrap, flex: group.style.flex};
          row.style.flexWrap = 'wrap';
          group.style.flex = '1 1 100%';
        }
        // The select's label names the input: the label for it, or the one
        // just before it.
        const label = document.querySelector('label[for="' + sel.id + '"]') ||
          (sel.previousElementSibling && sel.previousElementSibling.tagName === 'LABEL' ? sel.previousElementSibling : null);
        if (label) {
          input.id = sel.id + 'OrQ';
          label.htmlFor = input.id;
        } else {
          input.setAttribute('aria-label', 'Model');
        }
      } else {
        el.parentNode.insertBefore(box, el.nextSibling);
      }
      ['role', 'combobox', 'aria-autocomplete', 'list', 'aria-expanded', 'false', 'aria-controls', listID,
        'aria-describedby', listID + 'Hint', 'autocomplete', 'off', 'spellcheck', 'false', 'autocapitalize', 'off']
        .forEach((v, i, a) => { if (i % 2 === 0) input.setAttribute(v, a[i + 1]); });
      const p = {sel, box, isNew, input, layout, listEl: box.querySelector('.or-list'),
        hintEl: box.querySelector('.or-hint'), shown: [], active: -1, open: false};
      input.addEventListener('focus', () => show(p));
      input.addEventListener('input', () => {
        if (sel) setValue(p, input.value.trim());
        describeChoice(p);
        show(p);
      });
      input.addEventListener('keydown', e => keys(p, e));
      input.addEventListener('blur', () => setTimeout(() => {
        if (!p.box.contains(document.activeElement) && document.activeElement !== input) hide(p);
      }, 150));
      // mousedown, not click: the input keeps its focus, so the list does
      // not close under the pointer before the click lands.
      p.listEl.addEventListener('mousedown', e => {
        // The input keeps its focus whatever is pressed, the list's
        // scrollbar included, or the blur would shut the list under it.
        e.preventDefault();
        const opt = e.target.closest && e.target.closest('[role="option"]');
        if (opt) choose(p, opt.dataset.slug);
      });
      return p;
    }

    // setValue makes v the select's value, adding the option when the
    // select's own list does not hold it.
    function setValue(p, v) {
      const sel = p.sel;
      if (!sel) return;
      let opt = Array.from(sel.options).find(o => o.value === v);
      if (!opt) {
        opt = sel.querySelector('option[data-or]') || document.createElement('option');
        opt.dataset.or = '1';
        if (!opt.parentNode) sel.appendChild(opt);
        opt.value = v;
        opt.textContent = v;
      }
      sel.value = v;
    }

    function choose(p, slug) {
      p.input.value = slug;
      setValue(p, slug);
      describeChoice(p);
      hide(p);
      p.input.focus();
    }

    function show(p) {
      p.open = true;
      p.input.setAttribute('aria-expanded', 'true');
      list(p);
    }

    function hide(p) {
      p.open = false;
      p.active = -1;
      p.listEl.hidden = true;
      p.input.setAttribute('aria-expanded', 'false');
      p.input.removeAttribute('aria-activedescendant');
    }

    // list fills the listbox with the matches of what is typed.
    function list(p) {
      if (!cat) {
        p.listEl.hidden = true;
        return;
      }
      const q = p.input.value.trim();
      p.shown = matches(q);
      // The model typed is highlighted; with something typed and no exact
      // match, the best match is, so Enter takes it. With nothing typed none
      // is: Enter on an empty field must not pick a model.
      p.active = p.shown.findIndex(m => m.slug === q);
      if (p.active < 0 && q && p.shown.length) p.active = 0;
      if (!p.shown.length) {
        p.listEl.innerHTML = '<div class="or-none">No model matches; a slug typed in full is used as it is.</div>';
      } else {
        p.listEl.innerHTML = p.shown.map((m, i) =>
          '<div role="option" class="or-opt" id="' + p.listEl.id + '-' + i + '" data-slug="' + esc(m.slug) + '" ' +
            'aria-selected="' + (i === p.active) + '"><span class="or-slug">' + esc(m.slug) + '</span>' +
            '<span class="or-meta">' + esc(describe(m)) + '</span></div>').join('');
      }
      p.listEl.hidden = false;
      mark(p);
    }

    function mark(p) {
      p.listEl.querySelectorAll('[role="option"]').forEach((el, i) => el.setAttribute('aria-selected', i === p.active));
      const cur = p.active >= 0 && document.getElementById(p.listEl.id + '-' + p.active);
      if (cur) {
        p.input.setAttribute('aria-activedescendant', cur.id);
        const top = cur.offsetTop, bottom = top + cur.offsetHeight;
        if (top < p.listEl.scrollTop) p.listEl.scrollTop = top;
        else if (bottom > p.listEl.scrollTop + p.listEl.clientHeight) p.listEl.scrollTop = bottom - p.listEl.clientHeight;
      } else {
        p.input.removeAttribute('aria-activedescendant');
      }
    }

    function keys(p, e) {
      const n = p.shown.length;
      switch (e.key) {
        case 'ArrowDown':
        case 'ArrowUp':
          e.preventDefault();
          if (!p.open) { show(p); return; }
          if (!n) return;
          p.active = e.key === 'ArrowDown' ? (p.active + 1) % n : (p.active <= 0 ? n : p.active) - 1;
          mark(p);
          return;
        case 'Enter':
          // Enter picks the highlighted model; with the list shut it is the
          // dialog's, which a typed slug is already the value of.
          if (p.open && p.active >= 0 && p.shown[p.active]) {
            e.preventDefault();
            e.stopPropagation();
            choose(p, p.shown[p.active].slug);
          }
          return;
        case 'Escape':
          // The list closes first; a second Escape is the dialog's.
          if (p.open) {
            e.preventDefault();
            e.stopPropagation();
            hide(p);
          }
          return;
        case 'Tab':
          hide(p);
      }
    }

    // hint says what the picker is choosing from.
    function hint(p) {
      let t;
      if (cat) {
        t = cat.models.length + ' OpenRouter models; prices per million tokens.';
        if (cat.stale) t += ' This list is older than an hour: ' + (cat.error || 'OpenRouter could not be reached') + '.';
      } else if (catLoading) {
        t = 'Loading OpenRouter’s models…';
      } else {
        t = 'OpenRouter’s catalog is unavailable (' + (catErr || 'no answer') + '). Type the model’s slug, ' +
          'such as anthropic/claude-opus-5.5.';
      }
      p.hintEl.dataset.base = t;
      describeChoice(p);
    }

    // describeChoice adds what the typed or chosen model is to the hint.
    function describeChoice(p) {
      const v = p.input.value.trim();
      let t = p.hintEl.dataset.base || '';
      if (v) {
        const m = bySlug(v);
        if (m) t = m.slug + ': ' + describe(m) + '. ' + t;
        else if (!SLUG.test(v)) t = 'Not a model slug yet: OpenRouter names models author/model. ' + t;
        else if (cat) t = v + ' is not in the catalog; it is used as typed. ' + t;
      } else {
        t = 'Leave it empty for the default. ' + t;
      }
      p.hintEl.textContent = t;
    }

    // ── the key's credit and rate limit ────────────────────────────────────

    // keyInto shows the key's figures in the element id, reading them unless
    // a view already has them or force asks for a fresh read.
    function keyInto(id, force) {
      const box = typeof id === 'string' ? document.getElementById(id) : id;
      if (!box) return;
      keyBoxes.add(box);
      if (keyView) render(box);
      else box.innerHTML = '<div class="or-hint">Loading…</div>';
      if (force || !keyView || Date.now() - keyAsked > 60000) readKey();
    }

    function readKey() {
      if (!h.known()) { waitingPerms = true; return; }
      if (!h.canGlobal('secret.own')) { keyView = {forbidden: true}; renderAll(); return; }
      keyAsked = Date.now();
      api('/api/openrouter/key').then(v => {
        keyView = v && !v.error ? v : {error: (v && v.error) || 'no answer'};
        renderAll();
      }).catch(() => {});
    }

    // renderAll redraws every view still on the page, and forgets the rest.
    function renderAll() {
      keyBoxes.forEach(box => box.isConnected !== false ? render(box) : keyBoxes.delete(box));
    }

    function pct(part, whole) {
      return whole > 0 ? Math.max(0, Math.min(100, Math.round(part / whole * 100))) : 0;
    }

    function bar(fill, warnLow) {
      const color = warnLow ? (fill <= 10 ? 'var(--red)' : fill <= 25 ? 'var(--yellow)' : 'var(--green)')
        : (fill >= 90 ? 'var(--red)' : fill >= 75 ? 'var(--yellow)' : 'var(--accent)');
      return '<div class="or-bar"><div style="width:' + fill + '%;background:' + color + '"></div></div>';
    }

    function render(box) {
      const v = keyView || {};
      if (v.forbidden) {
        box.innerHTML = '<div class="or-hint">Your role keeps no credentials of its own, so there is no OpenRouter key of yours to show.</div>';
        return;
      }
      if (v.sign_in) {
        box.innerHTML = '<div class="or-hint">Sign in as yourself to see your OpenRouter key’s credit.</div>';
        return;
      }
      if (v.error && !v.has_key) {
        box.innerHTML = '<div class="or-warn">Could not read your OpenRouter key: ' + esc(v.error) + '</div>';
        return;
      }
      if (!v.has_key) {
        box.innerHTML = '<div class="or-hint">You have no OpenRouter key on this hub. ' +
          '<button class="btn" type="button" data-action="switchTab" data-arg="secrets">Add one on the Secrets tab</button></div>';
        return;
      }
      let out = '';
      if (v.error) {
        out += '<div class="or-warn">' + (v.code === 'openrouter_key_refused'
          ? 'OpenRouter refused this key. Replace it on the Secrets tab. '
          : 'OpenRouter could not be asked about this key. ') + esc(v.error) + '</div>';
      } else {
        if (typeof v.limit === 'number' && typeof v.limit_remaining === 'number') {
          const left = pct(v.limit_remaining, v.limit);
          out += '<div><div class="or-row"><strong>Credit left</strong><span>' + esc(usd(v.limit_remaining)) +
            ' of ' + esc(usd(v.limit)) + (v.limit_reset ? ', resets ' + esc(v.limit_reset) : '') + '</span></div>' +
            bar(left, true) + '</div>';
        } else {
          out += '<div class="or-row"><strong>Credit</strong><span>No limit on this key: it spends the account’s credits.</span></div>';
        }
        const spent = [['today', v.usage_daily], ['this week', v.usage_weekly], ['this month', v.usage_monthly]]
          .filter(x => typeof x[1] === 'number').map(x => usd(x[1]) + ' ' + x[0]);
        if (typeof v.usage === 'number') spent.push(usd(v.usage) + ' in all');
        if (spent.length) out += '<div class="or-row"><strong>Spent</strong><span>' + esc(spent.join(' · ')) + '</span></div>';
        const f = v.free_model_requests;
        if (f && f.limit > 0) {
          out += '<div><div class="or-row"><strong>Free-model requests today</strong><span>' + f.used + ' of ' + f.limit +
            '</span></div>' + bar(pct(f.used, f.limit)) + '</div>';
        }
        if (v.rate_limit && v.rate_limit.requests > 0) {
          out += '<div class="or-row"><strong>Rate limit</strong><span>' + v.rate_limit.requests + ' requests per ' +
            esc(v.rate_limit.interval) + '</span></div>';
        } else if (!(f && f.limit > 0)) {
          out += '<div class="or-row"><strong>Rate limit</strong><span>None stated for this key.</span></div>';
        }
        if (v.is_free_tier) out += '<div class="or-hint">A free-tier account: it has never bought credits.</div>';
        if (v.expires_at) out += '<div class="or-hint">The key expires ' + esc(new Date(v.expires_at).toLocaleString()) + '.</div>';
      }
      const at = v.fetched_at ? new Date(v.fetched_at).toLocaleTimeString() : '';
      out += '<div class="or-hint">' + (v.hub ? 'The hub’s key' : 'Key ' + esc(v.secret_name || '')) +
        (v.keys > 1 ? ', the newest of your ' + v.keys : '') + (at ? ' · as of ' + esc(at) : '') + '</div>';
      box.innerHTML = '<div class="or-key">' + out + '</div>';
    }

    // pushed is the hub's openrouter_key push: the figures, newly read.
    function pushed(v) {
      if (!v || typeof v !== 'object') return;
      keyView = v;
      keyAsked = Date.now();
      renderAll();
    }

    // reread follows a change to the secrets: a key added, replaced or
    // deleted reads differently, and a hub member other than this
    // dashboard's may have made it.
    function reread() {
      if (keyBoxes.size) readKey();
    }

    // perms is /api/me having answered: a view that waited on it reads now.
    function perms() {
      if (waitingPerms) {
        waitingPerms = false;
        readKey();
      }
      if (ovWanted) overview();
    }

    // ── the Overview ────────────────────────────────────────────────────────

    let ovWanted = false, ovIdx = null;

    // overview shows an OpenRouter project's key section, and loads the
    // catalog for its cost card; off hides it. Called on every render, so
    // it reads only when the project on screen changes.
    function overview(off) {
      ovWanted = !off;
      let sec = document.getElementById('orLimitsSection');
      if (off) {
        if (sec) sec.style.display = 'none';
        return;
      }
      // The cost card's prices: held, or not asked for again for a while.
      if (h.known()) loadCatalog(false);
      if (!sec) {
        const anchor = document.getElementById('ccLimitsSection');
        if (!anchor || !anchor.parentNode) return;
        sec = document.createElement('div');
        sec.className = 'section';
        sec.id = 'orLimitsSection';
        sec.innerHTML = '<div class="section-title">OpenRouter key</div>' +
          '<p class="form-hint" style="margin:4px 0 10px">The credit and rate limit of your own OpenRouter key, ' +
          'which this project’s runs spend for you. Updated once a minute while it is on screen.</p>' +
          '<div id="orLimitsBody"></div>';
        anchor.parentNode.insertBefore(sec, anchor.nextSibling);
      }
      sec.style.display = '';
      const idx = h.pidx();
      if (idx === ovIdx && keyBoxes.has(document.getElementById('orLimitsBody'))) return;
      ovIdx = idx;
      keyInto('orLimitsBody');
    }

    return h.mount({pick, unpick, overview, pushed, reread, perms, keyInto});
  };
})();
