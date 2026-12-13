// ── Schedules section (Task 20546) ───────────────────────────────────────────
//
// A project's schedules on its Tasks tab: when each fires next — in the
// viewer's local time and in the schedule's own zone — what its last firing
// did, with a link to the task it created or the reason it was skipped, and
// the controls to add, change, pause, resume, fire now and delete one. The
// dialog that adds or changes one offers the built-in presets, says in words
// what the cron expression fires ("every Monday at 09:00 Europe/Berlin") and
// lists the next five firings, all as the hub's own parser reads them: each
// edit of the expression or the zone asks GET …/schedules/preview, so the
// dialog can never promise a firing the hub would not make.
//
// Fetched when the section is first opened — first paint has no room for a
// section most visits never open, and opening the Tasks tab fetches nothing —
// and when a task's schedule badge is pressed. It runs outside the dashboard's
// IIFE and sees only the helpers it is handed (panelHelpers in 01-overview.js);
// the one name it puts on window is its factory.
//
// The hub decides who may do what (schedules_api.go): can_manage and can_run
// come with the list, and a schedule someone else owns asks before an edit or
// a resume makes it the viewer's. Every change, and every firing the hub's
// leader settles, is pushed to the project's dashboards as schedules_update;
// an open section reads its list again. Reads are numbered, so an older answer
// is never drawn over a newer one, and a project is matched by its path, never
// by its index, which shifts when the project list changes.
(function () {
  'use strict';

  window.cloopSchedulesPanel = function (h) {
    const {api, apiMethod, esc, toast} = h;
    const {openOverlay, closeOverlay} = window;
    const el = id => document.getElementById(id);
    // why is an error answer's message.
    const why = d => { const e = d && d.error; return !e ? '' : typeof e === 'string' ? e : (e.message || e.code || 'refused'); };

    let open = false;      // the section is expanded
    let shown = null;      // the path of the project whose list is drawn
    let list = null;       // its list, as the hub answered it
    let reads = 0;         // reads begun
    let drawn = 0;         // the newest read drawn
    let pushTimer = 0;     // a push's read, a moment after it
    let focusID = '';      // a schedule to bring into view once drawn
    const histOpen = {};   // the ids whose history is shown
    const histHTML = {};   // each one's history as last drawn, kept across redraws

    let editing = null;    // the schedule the dialog edits; null for a new one
    let previewSeq = 0;
    let previewTimer = 0;
    let saving = false;

    const idx = () => h.pidx();
    const base = () => '/api/projects/' + idx() + '/schedules';

    // ── the section ─────────────────────────────────────────────────────────

    function body() {
      const b = el('schedBody');
      if (b && !b.dataset.routed) {
        // The section is the bundle's markup, outside the roots mountPanel
        // routes, so its controls are routed here — to the same functions.
        b.dataset.routed = '1';
        b.addEventListener('click', e => {
          const c = e.target.closest && e.target.closest('[data-act]');
          if (!c || !b.contains(c) || c.disabled) return;
          const fn = fns[c.dataset.act];
          if (typeof fn === 'function') { e.preventDefault(); fn.call(c, c.dataset.arg); }
        });
      }
      return b;
    }

    function setOpen(on) {
      open = on;
      const b = body(), btn = el('schedToggleBtn');
      if (b) b.hidden = !on;
      if (btn) {
        btn.textContent = on ? 'Hide schedules' : 'Show schedules';
        btn.setAttribute('aria-expanded', on ? 'true' : 'false');
      }
    }

    function toggle() {
      setOpen(!open);
      if (open) refresh();
    }

    // refresh reads the list of the project on screen; the answer is drawn
    // unless a newer read was drawn first.
    function refresh() {
      if (!open || idx() === null) return Promise.resolve();
      const n = ++reads;
      if (!list) body().innerHTML = '<p class="form-hint">Loading…</p>';
      return api(base()).then(d => {
        if (n < drawn || !open) return;
        drawn = n;
        if (!d || d.error) {
          body().innerHTML = '<p class="form-hint" role="alert">The schedules could not be read: ' + esc(why(d) || 'no answer') + '</p>';
          return;
        }
        list = d;
        shown = d.path;
        render();
      }).catch(() => {});
    }

    // pushed: a schedule of a project changed or fired (schedules_update).
    function pushed(d) {
      if (!open || !d || !shown || d.project !== shown) return;
      clearTimeout(pushTimer);
      pushTimer = setTimeout(refresh, 250);
    }

    // shown: the Tasks tab came on screen, perhaps for another project.
    function shownTab() { if (open) refresh(); }

    // reset: the project on screen changed; nothing of the last one stays.
    function reset() {
      list = null;
      shown = null;
      Object.keys(histHTML).forEach(k => { delete histHTML[k]; delete histOpen[k]; });
      Object.keys(histOpen).forEach(k => { delete histOpen[k]; });
      drawn = ++reads;
      const b = el('schedBody');
      if (b) b.innerHTML = '';
      const c = el('schedCount');
      if (c) c.textContent = '';
    }

    // focus opens the section on schedule id — a task's badge was pressed.
    function focus(id) {
      focusID = id || '';
      if (!open) setOpen(true);
      return refresh();
    }

    function local(iso) {
      if (!iso) return '';
      const d = new Date(iso);
      return isNaN(d) ? '' : d.toLocaleString([], {weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit',
        minute: '2-digit', timeZoneName: 'short'});
    }

    const RUN_WORDS = {
      started: 'a run started for it', handed: 'a run started on the project’s device', queued: 'its run is queued for a runner',
      joined: 'the run in progress took it up', gate: 'it is a review gate', held: 'no run: a review gate ahead holds it',
      refused: 'no run was started', failed: 'its run could not start', settled: 'it was taken up already',
      due: 'deciding its run…', deciding: 'deciding its run…',
    };
    const SKIP_WORDS = {
      skipped_overlap: 'Skipped: an earlier task was unfinished', skipped_missed: 'Skipped: missed while the hub was down',
      skipped_refused: 'Skipped: the run was refused', skipped_owner: 'Skipped: its owner may no longer be acted for',
    };

    // firingLine says what a firing did: the task it created, linked, and its
    // run, or why it was skipped.
    function firingLine(f) {
      let s;
      if (f.task_id) {
        s = 'Created <a href="#" data-act="task" data-arg="' + (+f.task_id) + '">task #' + (+f.task_id) + '</a>';
        if (f.run && RUN_WORDS[f.run]) s += ' — ' + esc(RUN_WORDS[f.run]);
      } else if (f.outcome === 'pending') {
        s = 'Creating its task…';
      } else {
        s = esc(SKIP_WORDS[f.outcome] || f.outcome);
      }
      if (f.reason) s += '<span class="sc-reason">' + esc(f.reason) + '</span>';
      if (f.requested_by) s += '<span class="sc-muted"> · run now, acting for ' + esc(f.requested_by) + '</span>';
      return s;
    }

    function stateChip(s) {
      if (s.problem) return '<span class="sc-chip sc-bad">Cannot fire</span>';
      if (s.enabled) return s.due ? '<span class="sc-chip sc-on">Due now</span>' : '<span class="sc-chip sc-on">On</span>';
      return s.note ? '<span class="sc-chip sc-bad">Turned off by cloop</span>' : '<span class="sc-chip">Paused</span>';
    }

    function card(s) {
      const d = list, manage = d.can_manage, id = esc(s.id);
      const gate = s.template && s.template.human_gate
        ? (s.template.gate_before ? ' · a review gate holds each task' : ' · each firing is a review gate') : '';
      let next = '';
      if (s.enabled && s.next_run_at) {
        next = '<div class="sc-line"><span class="sc-k">Next</span><span>' + esc(local(s.next_run_at)) + ' <span class="sc-muted">your time</span>' +
          '<span class="sc-zone">' + esc(s.next_run_zone || '') + ' in ' + esc(s.tz) + '</span></span></div>';
      } else if (!s.enabled) {
        next = '<div class="sc-line"><span class="sc-k">Next</span><span class="sc-muted">none while it is ' + (s.note ? 'off' : 'paused') + '</span></div>';
      }
      const last = s.last
        ? '<div class="sc-line"><span class="sc-k">Last</span><span>' + esc(s.last.fire_at_zone || local(s.last.fire_at)) + ': ' + firingLine(s.last) + '</span></div>'
        : '<div class="sc-line"><span class="sc-k">Last</span><span class="sc-muted">it has not fired yet</span></div>';
      const note = s.problem || s.note;
      return '<div class="sc-card' + (focusID === s.id ? ' sc-focus' : '') + '" id="sc-' + id + '" role="listitem">' +
        '<div class="sc-head"><h4 class="sc-name">' + esc(s.name) + '</h4>' + stateChip(s) +
          '<span class="sc-muted sc-owner">acts for ' + (s.yours ? 'you' : esc(s.owner)) + '</span></div>' +
        '<div class="sc-line"><span class="sc-k">When</span><span>' + esc(s.describe || s.cron) + esc(gate) +
          '<code class="sc-cron">' + esc(s.cron) + '</code></span></div>' +
        next + last +
        '<div class="sc-line"><span class="sc-k">Task</span><span>' + esc(s.template ? s.template.title : '') + '</span></div>' +
        (note ? '<div class="sc-note" role="note">' + esc(note) + '</div>' : '') +
        '<div class="sc-acts">' +
          (manage && d.can_run ? '<button class="btn" data-act="run" data-arg="' + id + '" title="Create its task now and start a run when none is going; its next firing stays where it is">Run now</button>' : '') +
          (manage ? '<button class="btn" data-act="flip" data-arg="' + id + '">' + (s.enabled ? 'Pause' : 'Resume') + '</button>' +
            '<button class="btn" data-act="edit" data-arg="' + id + '">Edit</button>' : '') +
          '<button class="btn" data-act="hist" data-arg="' + id + '" aria-expanded="' + (histOpen[s.id] ? 'true' : 'false') + '">History</button>' +
          (manage ? '<button class="btn danger" data-act="del" data-arg="' + id + '">Delete</button>' : '') +
        '</div>' +
        // An open history keeps what it last showed while it is read again:
        // a push redraws the list, and the history must not blink.
        '<div class="sc-hist" id="sch-' + id + '"' + (histOpen[s.id] ? '>' + (histHTML[s.id] || '') : ' hidden>') + '</div>' +
      '</div>';
    }

    function render() {
      const b = body(), d = list;
      if (!b || !d) return;
      const c = el('schedCount');
      if (c) c.textContent = d.schedules.length ? '(' + d.schedules.length + ')' : '';
      if (d.feature) {
        b.innerHTML = '<p class="form-hint">' + esc(d.note || '') + '</p>';
        return;
      }
      b.innerHTML =
        '<div class="sc-bar"><p class="form-hint" style="margin:0;flex:1 1 260px">A schedule adds its task to this project at set times, and the hub ' +
          'starts a run for it when none is going, acting for the schedule’s owner.</p>' +
          (d.can_manage ? '<button class="btn primary" data-act="add">+ New schedule</button>' : '') + '</div>' +
        (d.schedules.length ? '<div class="sc-list" role="list" aria-label="Schedules">' + d.schedules.map(card).join('') + '</div>'
          : '<p class="form-hint">No schedules yet.' + (d.can_manage ? ' Start from a preset: a weekly security scan, patching, or update deployment.' : '') + '</p>');
      d.schedules.forEach(s => { if (histOpen[s.id]) loadHistory(s.id); });
      if (focusID) {
        const target = el('sc-' + focusID);
        if (!target) toast('That schedule was deleted', 'err');
        else bringIntoView(target);
        focusID = '';
      }
    }

    // bringIntoView scrolls target below the sticky header.
    function bringIntoView(target) {
      const hdr = document.querySelector('header');
      const top = target.getBoundingClientRect().top + window.scrollY - (hdr ? hdr.getBoundingClientRect().height : 0) - 12;
      window.scrollTo({top: Math.max(0, top), behavior: 'smooth'});
      const name = target.querySelector('.sc-name');
      if (name) { name.tabIndex = -1; name.focus({preventScroll: true}); }
    }

    const byID = id => list && list.schedules.find(s => s.id === id);

    // ── a schedule's controls ───────────────────────────────────────────────

    function task(id) {
      if (typeof window.openTaskDetails === 'function') window.openTaskDetails(+id);
    }

    function hist(id) {
      histOpen[id] = !histOpen[id];
      const box = el('sch-' + id);
      const btn = document.querySelector('[data-act="hist"][data-arg="' + id + '"]');
      if (btn) btn.setAttribute('aria-expanded', histOpen[id] ? 'true' : 'false');
      if (!box) return;
      box.hidden = !histOpen[id];
      if (histOpen[id]) loadHistory(id);
    }

    function loadHistory(id) {
      const box = el('sch-' + id);
      if (!box) return;
      if (!box.innerHTML) box.innerHTML = '<p class="form-hint">Loading…</p>';
      api(base() + '/' + encodeURIComponent(id) + '/history?limit=20').then(d => {
        const now = el('sch-' + id);
        if (!now || !histOpen[id]) return;
        if (!d || d.error) { now.innerHTML = '<p class="form-hint" role="alert">' + esc(why(d) || 'The history could not be read') + '</p>'; return; }
        const fs = d.firings || [];
        now.innerHTML = histHTML[id] = fs.length
          ? '<ol class="sc-firings">' + fs.map(f => '<li><span class="sc-when">' + esc(f.fire_at_zone || '') +
              '<span class="sc-muted"> (' + esc(local(f.fire_at)) + ')</span></span>' + firingLine(f) + '</li>').join('') + '</ol>'
          : '<p class="form-hint">It has not fired yet.</p>';
      }).catch(() => {});
    }

    function run(id) {
      const s = byID(id);
      if (!s || !confirm('Fire “' + s.name + '” now? Its task is created now, and a run of the project starts for it, ' +
          'acting for you, when none is going. Its next scheduled firing stays where it is.')) return;
      return api(base() + '/' + encodeURIComponent(id) + '/run', {}).then(d => {
        if (!d || d.error) { toast(why(d) || 'Refused', 'err'); return; }
        const words = RUN_WORDS[d.run] || 'the hub decides its run';
        toast('Created task #' + d.task_id + ': ' + words, d.run === 'refused' || d.run === 'failed' ? 'err' : 'ok');
        refresh();
      }).catch(() => {});
    }

    function flip(id) {
      const s = byID(id);
      if (!s) return;
      if (s.enabled) return change(apiMethod('POST', base() + '/' + encodeURIComponent(id) + '/disable', {}), 'Paused “' + s.name + '”');
      const takeOver = !s.yours && h.oidc();
      if (takeOver && !confirm('“' + s.name + '” acts for ' + s.owner + '. Resuming it makes it yours: its runs act for you from now on.')) return;
      return change(apiMethod('POST', base() + '/' + encodeURIComponent(id) + '/enable', {take_over: takeOver}), 'Resumed “' + s.name + '”');
    }

    function del(id) {
      const s = byID(id);
      if (!s || !confirm('Delete the schedule “' + s.name + '”? It fires no more; the tasks it created stay.')) return;
      return change(apiMethod('DELETE', base() + '/' + encodeURIComponent(id)), 'Deleted “' + s.name + '”');
    }

    function change(p, done) {
      return p.then(d => {
        if (!d || d.error) { toast(why(d) || 'Refused', 'err'); return; }
        toast(done, 'ok');
        refresh();
      }).catch(() => {});
    }

    // ── the dialog ──────────────────────────────────────────────────────────

    const ZONE = (() => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch (_) { return 'UTC'; } })();

    function add() { openDialog(null); }
    function edit(id) { const s = byID(id); if (s) openDialog(s); }

    function openDialog(s) {
      if (!list || !list.can_manage) return;
      editing = s;
      saving = false;
      const spec = s || {name: '', cron: '0 9 * * 1', tz: ZONE, enabled: true, overlap: 'skip', missed: 'run_once',
        template: {title: '', description: ''}};
      el('sc-dtitle').textContent = s ? 'Edit schedule' : 'New schedule';
      el('sc-presets').hidden = !!s;
      el('sc-presets').innerHTML = s ? '' : '<span class="sc-k">Start from</span>' +
        (list.presets || []).map(p => '<button type="button" class="btn" data-act="preset" data-arg="' + esc(p.key) + '" title="' +
          esc(p.summary) + '">' + esc(p.label) + '</button>').join('');
      el('sc-owned').hidden = !s || s.yours || !h.oidc();
      el('sc-owned').textContent = s && !s.yours ? '“' + s.name + '” acts for ' + s.owner +
        '. Saving makes it yours: its runs act for you from then on.' : '';
      fill(spec);
      el('sc-err').textContent = '';
      zones();
      openOverlay('sc-overlay', {dismiss: close, focus: '#sc-name'});
      loadRequirements(spec.template && spec.template.requirements);
      preview();
    }

    function close() {
      closeOverlay('sc-overlay');
      editing = null;
      clearTimeout(previewTimer);
    }

    function fill(spec) {
      const t = spec.template || {};
      el('sc-name').value = spec.name || '';
      el('sc-cron').value = spec.cron || '';
      el('sc-tz').value = spec.tz || ZONE;
      el('sc-title').value = t.title || '';
      el('sc-desc').value = t.description || '';
      el('sc-prio').value = t.priority || '';
      el('sc-tags').value = (t.tags || []).join(', ');
      el('sc-max').value = t.max_minutes || '';
      el('sc-review').value = t.human_gate ? (t.gate_before ? 'before' : 'only') : 'none';
      el('sc-overlap').value = spec.overlap || 'skip';
      el('sc-missed').value = spec.missed || 'run_once';
      el('sc-enabled').checked = spec.enabled !== false;
      review();
    }

    function preset(key) {
      const p = (list.presets || []).find(x => x.key === key);
      if (!p) return;
      const spec = JSON.parse(JSON.stringify(p.spec));
      spec.tz = el('sc-tz').value.trim() || ZONE;
      fill(spec);
      document.querySelectorAll('#sc-presets [data-act="preset"]').forEach(b => b.setAttribute('aria-pressed', b.dataset.arg === key ? 'true' : 'false'));
      el('sc-hint').textContent = p.summary;
      preview();
    }

    // review shows what the review choice does, and keeps a gate alone from
    // offering what only work takes.
    function review() {
      const v = el('sc-review').value;
      el('sc-hint').textContent = v === 'before'
        ? 'Each firing puts a review gate ahead of its task: nothing of it runs until someone approves. A gate holds every task queued after it.'
        : v === 'only' ? 'Each firing is a review gate and nothing else: the run stops there until someone approves.' : '';
      const work = v !== 'only';
      el('sc-max').disabled = !work;
      el('sc-reqs').querySelectorAll('input').forEach(i => { i.disabled = !work; });
    }

    function zones() {
      const dl = el('sc-zones');
      if (!dl || dl.childElementCount) return;
      let all = [];
      try { all = Intl.supportedValuesOf('timeZone'); } catch (_) { all = []; }
      if (all.indexOf('UTC') < 0) all.unshift('UTC');
      dl.innerHTML = all.map(z => '<option value="' + esc(z) + '"></option>').join('');
    }

    function loadRequirements(linked) {
      const box = el('sc-reqs');
      linked = (linked || []).map(Number);
      box.innerHTML = '<span class="sc-muted">Loading…</span>';
      api(h.pUrl('/api/requirements')).then(d => {
        if (!el('sc-overlay') || !d || !d.requirements) { box.innerHTML = '<span class="sc-muted">None</span>'; return; }
        const offer = d.requirements.filter(q => q.status === 'approved' || linked.indexOf(+q.id) >= 0);
        box.innerHTML = offer.length ? offer.map(q => '<label class="sc-req"><input type="checkbox" value="' + (+q.id) + '"' +
            (linked.indexOf(+q.id) >= 0 ? ' checked' : '') + '> R-' + (+q.id) + ' ' + esc(q.title || '') + '</label>').join('')
          : '<span class="sc-muted">The project has no approved requirements.</span>';
        review();
      }).catch(() => { box.innerHTML = ''; });
    }

    // preview asks the hub what the expression fires, a moment after the
    // last keystroke.
    function preview() {
      clearTimeout(previewTimer);
      previewTimer = setTimeout(() => {
        const n = ++previewSeq;
        const cron = el('sc-cron').value, tz = el('sc-tz').value;
        const out = el('sc-preview');
        api(base() + '/preview?cron=' + encodeURIComponent(cron) + '&tz=' + encodeURIComponent(tz)).then(d => {
          if (n !== previewSeq) return;
          if (!d || d.error || !d.describe) {
            out.innerHTML = '<span class="sc-bad-text" role="alert">' + esc(why(d) || 'No preview: the hub did not answer') + '</span>';
            return;
          }
          out.innerHTML = '<strong>' + esc(d.describe) + '</strong><ol class="sc-nexts">' +
            (d.next || []).map(t => '<li>' + esc(t.zone) + '<span class="sc-muted"> — ' + esc(local(t.at)) + ' your time</span></li>').join('') + '</ol>';
        }).catch(() => {});
      }, 300);
    }

    function spec() {
      const v = el('sc-review').value, num = id => parseInt(el(id).value, 10) || 0;
      const reqs = v === 'only' ? [] : Array.from(el('sc-reqs').querySelectorAll('input:checked')).map(i => +i.value);
      return {
        name: el('sc-name').value.trim(), cron: el('sc-cron').value.trim(), tz: el('sc-tz').value.trim(),
        enabled: el('sc-enabled').checked, overlap: el('sc-overlap').value, missed: el('sc-missed').value,
        template: {
          title: el('sc-title').value.trim() || el('sc-name').value.trim(), description: el('sc-desc').value.trim(),
          priority: num('sc-prio'), tags: el('sc-tags').value.split(',').map(x => x.trim()).filter(Boolean),
          requirements: reqs, human_gate: v !== 'none', gate_before: v === 'before',
          max_minutes: v === 'only' ? 0 : num('sc-max'),
        },
      };
    }

    function save() {
      if (saving) return;
      const body = spec(), s = editing;
      if (!body.name) { el('sc-err').textContent = 'Give the schedule a name.'; el('sc-name').focus(); return; }
      if (s && !s.yours && h.oidc()) body.take_over = true;
      saving = true;
      el('sc-save').disabled = true;
      const p = s ? apiMethod('PUT', base() + '/' + encodeURIComponent(s.id), body) : api(base(), body);
      return p.then(d => {
        saving = false;
        el('sc-save').disabled = false;
        if (!d || d.error) { el('sc-err').textContent = why(d) || 'Refused'; return; }
        close();
        toast((s ? 'Saved “' : 'Added “') + d.schedule.name + '”: ' + d.schedule.describe, 'ok');
        focusID = d.schedule.id;
        refresh();
      }).catch(() => { saving = false; el('sc-save').disabled = false; });
    }

    const fns = h.mount({toggle, refresh, pushed, shown: shownTab, reset, focus, add, edit, run, flip, del, hist, task,
      close, save, preset, review, preview}, null, null, `
<div id="sc-overlay" data-overlay="flex" data-dismiss="close" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:85;align-items:center;justify-content:center">
  <style>
    /* z-index 85: over the Tasks tab's floating add button (80) a phone shows, under the toast (100). */
    #schedBody .sc-bar { display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin-bottom:10px; }
    .sc-list { display:flex; flex-direction:column; gap:10px; }
    .sc-card { background:var(--surface); border:1px solid var(--border); border-radius:var(--radius); padding:12px 14px; overflow-wrap:anywhere; }
    .sc-card.sc-focus { border-color:var(--accent); box-shadow:0 0 0 1px var(--accent); }
    .sc-head { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:6px; }
    .sc-name { font-size:14px; font-weight:600; margin:0; outline:none; }
    .sc-owner { margin-left:auto; font-size:12px; }
    .sc-chip { font-size:11px; border:1px solid var(--border); border-radius:8px; padding:1px 7px; color:var(--muted); }
    .sc-chip.sc-on { color:var(--green); border-color:var(--green); }
    .sc-chip.sc-bad { color:var(--red); border-color:var(--red); }
    .sc-line { display:flex; gap:8px; font-size:12.5px; line-height:1.5; margin:2px 0; }
    .sc-line > span:last-child { min-width:0; }
    .sc-k { flex:0 0 42px; color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.4px; padding-top:2px; }
    .sc-muted { color:var(--muted); }
    .sc-zone { display:block; color:var(--muted); font-size:12px; }
    .sc-cron { display:block; color:var(--muted); font-size:11.5px; }
    .sc-reason { display:block; color:var(--muted); font-size:12px; }
    .sc-note { font-size:12px; border-left:3px solid var(--red); padding:4px 8px; margin:6px 0; }
    .sc-acts { display:flex; flex-wrap:wrap; gap:6px; margin-top:8px; }
    .sc-acts .btn { padding:4px 10px; font-size:12px; }
    .sc-hist { margin-top:8px; border-top:1px solid var(--border); padding-top:6px; }
    .sc-firings { margin:0; padding-left:18px; font-size:12px; line-height:1.5; }
    .sc-firings li { margin:4px 0; }
    .sc-firings .sc-when { display:block; }
    #sc-box { background:var(--surface); border:1px solid var(--border); border-radius:var(--radius); width:640px; max-width:96vw;
      max-height:90vh; display:flex; flex-direction:column; overflow-wrap:anywhere; }
    #sc-box .sc-dhead { display:flex; align-items:center; justify-content:space-between; padding:14px 18px; border-bottom:1px solid var(--border); }
    #sc-box .sc-dhead h2 { font-size:14px; font-weight:600; margin:0; }
    #sc-box .sc-dbody { padding:14px 18px; overflow-y:auto; flex:1 1 auto; min-height:0; }
    #sc-box .modal-footer { padding:12px 18px; border-top:1px solid var(--border); margin-top:0; align-items:center; }
    #sc-box fieldset { border:0; padding:0; margin:0 0 12px; min-width:0; }
    #sc-box legend { font-size:11px; text-transform:uppercase; letter-spacing:.5px; color:var(--muted); margin-bottom:6px; padding:0; }
    .sc-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:8px 12px; }
    .sc-grid label, .sc-field { display:flex; flex-direction:column; gap:3px; font-size:12px; min-width:0; }
    #sc-presets { display:flex; flex-wrap:wrap; gap:6px; align-items:center; margin-bottom:12px; }
    #sc-presets .btn { padding:4px 10px; font-size:12px; }
    #sc-presets .btn[aria-pressed="true"] { border-color:var(--accent); color:var(--accent); }
    #sc-preview { font-size:12.5px; margin-top:8px; padding:8px 10px; border:1px solid var(--border); border-radius:6px; min-height:20px; }
    .sc-nexts { margin:6px 0 0; padding-left:18px; }
    .sc-bad-text { color:var(--red); }
    #sc-owned { font-size:12px; border-left:3px solid var(--yellow, #d29922); padding:4px 8px; margin:0 0 12px; }
    #sc-reqs { display:flex; flex-direction:column; gap:4px; max-height:140px; overflow-y:auto; font-size:12px; }
    .sc-req { display:flex; gap:6px; align-items:flex-start; }
    #sc-err { color:var(--red); font-size:12px; margin-right:auto; }
  </style>
  <div id="sc-box" role="dialog" aria-modal="true" aria-labelledby="sc-dtitle">
    <div class="sc-dhead">
      <h2 id="sc-dtitle">New schedule</h2>
      <button class="dc-close btn" data-act="close" aria-label="Close" style="padding:2px 8px">&times;</button>
    </div>
    <div class="sc-dbody">
      <p id="sc-owned" hidden></p>
      <div id="sc-presets"></div>
      <fieldset>
        <legend>When</legend>
        <div class="sc-grid">
          <label>Name<input class="form-input" id="sc-name" maxlength="100" autocomplete="off"></label>
          <label>Cron expression<input class="form-input" id="sc-cron" maxlength="256" autocomplete="off" spellcheck="false"
            data-input="preview" placeholder="0 9 * * 1" style="font-family:monospace"></label>
          <label>Time zone<input class="form-input" id="sc-tz" maxlength="64" autocomplete="off" spellcheck="false"
            list="sc-zones" data-input="preview" placeholder="Europe/Berlin"></label>
        </div>
        <datalist id="sc-zones"></datalist>
        <div id="sc-preview" aria-live="polite"></div>
        <p class="form-hint" style="margin:6px 0 0">Minute, hour, day of month, month, day of week — read in the time zone. A schedule fires at most every five minutes.</p>
      </fieldset>
      <fieldset>
        <legend>The task each firing creates</legend>
        <div class="sc-field"><label for="sc-title">Title</label><input class="form-input" id="sc-title" maxlength="1024"></div>
        <div class="sc-field" style="margin-top:8px"><label for="sc-desc">Description</label>
          <textarea class="form-textarea" id="sc-desc" rows="5"></textarea></div>
        <div class="sc-grid" style="margin-top:8px">
          <label>Priority (1 = highest)<input class="form-input" id="sc-prio" type="number" min="0" placeholder="end of the queue"></label>
          <label>Tags<input class="form-input" id="sc-tags" placeholder="security, scheduled"></label>
          <label>Time limit (minutes)<input class="form-input" id="sc-max" type="number" min="0" placeholder="project's default"></label>
        </div>
        <div class="sc-field" style="margin-top:8px"><span>Requirements it implements</span><div id="sc-reqs"></div></div>
      </fieldset>
      <fieldset>
        <legend>Review and policies</legend>
        <div class="sc-grid">
          <label>Human review<select class="form-input form-select" id="sc-review" data-change="review">
            <option value="none">None: the task runs in its turn</option>
            <option value="before">A review gate before the task</option>
            <option value="only">A review gate only</option>
          </select></label>
          <label>While an earlier task is unfinished<select class="form-input form-select" id="sc-overlap">
            <option value="skip">Skip the firing</option>
            <option value="queue_one">Queue at most one more</option>
          </select></label>
          <label>A firing missed while the hub was down<select class="form-input form-select" id="sc-missed">
            <option value="run_once">Run it once</option>
            <option value="skip">Skip it</option>
          </select></label>
        </div>
        <p class="form-hint" id="sc-hint" style="margin:6px 0 0"></p>
        <label class="sc-req" style="margin-top:8px"><input type="checkbox" id="sc-enabled"> On: fires at its times</label>
      </fieldset>
    </div>
    <div class="modal-footer">
      <span id="sc-err" role="alert"></span>
      <button class="btn" data-act="close">Cancel</button>
      <button class="btn primary" id="sc-save" data-act="save">Save</button>
    </div>
  </div>
</div>`);
    return fns;
  };
})();
