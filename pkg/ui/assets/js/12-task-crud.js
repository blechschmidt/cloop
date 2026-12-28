// ── Task CRUD ────────────────────────────────────────────────────────────────

function parseDepsInput(val) {
  if (!val || !val.trim()) return [];
  return val.split(',').map(s => parseInt(s.trim(), 10)).filter(n => !isNaN(n) && n > 0);
}

// The Add Task form's fields, read and emptied by Add Task and Decompose.
const ADD_TASK_FIELDS = ['newTaskTitle', 'newTaskDesc', 'newTaskPriority', 'newTaskDeps'];

function addTaskForm() {
  const [title, description, priority, deps] = ADD_TASK_FIELDS.map(id => document.getElementById(id).value);
  return {title: title.trim(), description: description.trim(),
          priority: parseInt(priority)||0, depends_on: parseDepsInput(deps)};
}

function clearAddTask() {
  ADD_TASK_FIELDS.forEach(id => { document.getElementById(id).value = ''; });
}

// Input files for a new task (Task 20511): picked with it, uploaded once it
// exists, by deferred/attachments.js.
ACTIONS.pickTaskFiles = () => document.getElementById('newTaskFiles').click();
ACTIONS.taskFilesPicked = function() {
  const n = this.files.length;
  document.getElementById('newTaskFilesBtn').textContent = n ? 'Files ('+n+')' : 'Files';
};

act('submitAddTask', function() {
  const f = addTaskForm(), title = f.title;
  if (!title) { toast('Title is required', 'err'); return; }
  api(pUrl('/api/task/add'), f).then(d => {
    if (d.ok) {
      clearAddTask();
      const fi = document.getElementById('newTaskFiles'), files = Array.from(fi.files);
      fi.value = '';
      ACTIONS.taskFilesPicked.call(fi);
      if (files.length && d.task) panelAct('attachments', 'upload', d.task.id, files);
      toast('Task added: '+title, 'ok');
      // Optimistically merge the returned task into appState so the row
      // appears immediately, without waiting for the WS state_diff round-trip
      // or a full /api/state refetch. The server still broadcasts a state_diff
      // for this mutation; applyStateDiff is idempotent for adds (existing IDs
      // become a field merge), so the dupe arrival is harmless.
      if (d.task && typeof applyStateDiff === 'function') {
        try { applyStateDiff({tasks_added: [d.task]}); } catch(_) {}
      }
    } else toast(d.error||'Add failed', 'err');
  }).catch(() => toast('Request failed', 'err'));
});

// Decompose (Task 20441): rather than add the task typed above as one, have
// the AI break it into a plan of several. The title and description become
// the suggestions panel's request, and the plan arrives there as cards to add
// one at a time or all at once; the priority and dependencies typed with the
// task go to each task of the plan. The form empties once the hub has taken
// the job — the request now sits in the panel — and keeps what was typed if
// it is refused.
act('decomposeNewTask', function() {
  const f = addTaskForm();
  if (!f.title) { toast('Title is required', 'err'); return; }
  // One generation at a time per project: Generate is disabled while one runs.
  if (document.getElementById('suggestBtn').disabled) { toast('Suggestions are still being generated', 'err'); return; }
  if (document.getElementById('suggestPanel').style.display === 'none') toggleSuggestPanel();
  document.getElementById('suggestInput').value = f.description ? f.title+'\n\n'+f.description : f.title;
  document.getElementById('suggestCount').value = '';
  syncSuggestMode();
  runSuggest({priority: f.priority, depends_on: f.depends_on}, clearAddTask);
  document.getElementById('suggestStatusLine').scrollIntoView({block: 'nearest'});
});

// Ctrl+Enter (Cmd+Enter on a Mac) adds the task from its description box,
// where a plain Enter is a new line.
ACTIONS.addTaskDescKey = function(e) {
  if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    submitAddTask();
  }
};

act('setStatus', function(id, status) {
  api(pUrl('/api/task/status'), {id, status}).then(d => {
    if (d.ok) { toast('Task '+id+': '+status, 'ok'); refreshState(); }
    else toast(d.error||'Update failed', 'err');
  }).catch(() => toast('Request failed', 'err'));
}, el => [+el.dataset.arg, el.dataset.argStatus]);

// The two verdicts on a task recorded done on a provider refusal (Task 20224):
// deferred/ledger.js, fetched on the first press (Task 20477 moved them there
// to pay for the review gate's row).
act('reopenAbortedTask', id => panelAct('ledger', 'reopen', id), NUM);
act('clearAbortedTask', id => panelAct('ledger', 'clear', id), NUM);

// Human review gates (Task 20477). A new one goes to the end of the queue, to
// be dragged where the run should stop. Approving one where the run stopped at
// it starts the run again; the list itself follows the hub's state_diff.
act('addReviewGate', () => api(pUrl('/api/tasks/gate'), {}).then(d =>
  toast(d.ok ? 'Gate #'+d.id+' added: drag it to where runs should stop' : d.error, d.ok ? 'ok' : 'err')).catch(() => toast('Request failed', 'err')));
act('approveGate', id => api(pUrl('/api/tasks/'+id+'/approve'), {}).then(d => {
  toast(d.ok ? 'Gate #'+id+' approved' : d.error, d.ok ? 'ok' : 'err');
  if (d.waiting) apiRun();
}).catch(() => toast('Request failed', 'err')), NUM);

act('removeTask', function(id) {
  pendingDeleteId = id;
  const task = appState && appState.plan && appState.plan.tasks
    ? appState.plan.tasks.find(t => t.id === id) : null;
  const title = task ? task.title : '#' + id;
  document.getElementById('deleteModalMsg').textContent =
    'Delete task "' + title + '"? This action cannot be undone.';
  openOverlay('delete-modal-overlay', {dismiss: closeDeleteModal});
}, NUM);

act('closeDeleteModal', function() {
  closeOverlay('delete-modal-overlay');
  pendingDeleteId = null;
});

act('executeDeleteTask', function() {
  const id = pendingDeleteId;
  closeDeleteModal();
  if (!id) return;
  apiMethod('DELETE', pUrl('/api/tasks/' + id), null).then(d => {
    if (d.ok) { toast('Task #' + id + ' removed', 'ok'); refreshState(); }
    else toast(d.error || 'Remove failed', 'err');
  }).catch(() => toast('Request failed', 'err'));
});

// ── Drag-and-drop handlers ───────────────────────────────────────────────────

actOn('dragstart', 'onDragStart', function(e, id) {
  dragSrcId = id;
  e.dataTransfer.effectAllowed = 'move';
  // Use setTimeout so the class is applied after browser snapshot
  setTimeout(() => {
    const el = document.querySelector('.task-item[data-task-id="'+id+'"]');
    if (el) el.classList.add('dragging');
  }, 0);
}, EV_NUM);

actOn('dragover', 'onDragOver', function(e, id) {
  e.preventDefault();
  e.dataTransfer.dropEffect = 'move';
  document.querySelectorAll('.task-item').forEach(el => el.classList.remove('drag-over'));
  const el = document.querySelector('.task-item[data-task-id="'+id+'"]');
  if (el && id !== dragSrcId) el.classList.add('drag-over');
}, EV_NUM);

actOn('dragleave', 'onDragLeave', function(e, row) {
  row.classList.remove('drag-over');
}, (el, ev) => [ev, el]);

actOn('drop', 'onDrop', function(e, targetId) {
  e.preventDefault();
  document.querySelectorAll('.task-item').forEach(el => el.classList.remove('drag-over', 'dragging'));
  const srcId = dragSrcId;
  dragSrcId = null;
  if (srcId === null || srcId === targetId) return;
  if (!appState || !appState.plan || !appState.plan.tasks) return;

  // Splice the queue the user is looking at. This used to re-sort every task in
  // the plan by priority alone and index into *that*, which is a different list
  // from the rendered one whenever a pinned or running row has floated to the
  // top — so a drag across that boundary moved the task somewhere the user had
  // not pointed at, and often nowhere at all: dropping a task onto the pinned
  // row above it produced exactly the order that was already on screen, and the
  // row snapped back (Task 20299).
  const ids = renderedQueue.slice();
  const fromIdx = ids.indexOf(srcId);
  const toIdx   = ids.indexOf(targetId);
  if (fromIdx === -1 || toIdx === -1) return;

  // Pinned tasks lead the queue by definition, so a drop that would interleave
  // the two groups cannot be honoured — priorities alone cannot express it, and
  // silently clamping the task to its own group's edge would look like the drag
  // landed somewhere it did not. Say so instead.
  const byId = appState.plan.tasks;
  const pinnedOf = id => { const t = byId.find(x => x.id === id); return !!(t && t.pinned); };
  if (pinnedOf(srcId) !== pinnedOf(targetId)) {
    // Name the task and the command: pinning has no control in this dashboard,
    // so "unpin it" alone leaves the user with a rule and no way to satisfy it.
    const pinnedId = pinnedOf(srcId) ? srcId : targetId;
    toast('Task #' + pinnedId + ' is pinned, and pinned tasks always run first. ' +
          'Run "cloop task unpin ' + pinnedId + '" to reorder across it.', 'err');
    return;
  }

  ids.splice(fromIdx, 1);
  ids.splice(toIdx, 0, srcId);

  apiMethod('POST', pUrl('/api/tasks/reorder'), {ids}).then(d => {
    if (d.ok) refreshState();
    else toast(d.error || 'Reorder failed', 'err');
  }).catch(() => toast('Request failed', 'err'));
}, EV_NUM);

actOn('dragend', 'onDragEnd', function(e) {
  document.querySelectorAll('.task-item').forEach(el => el.classList.remove('dragging', 'drag-over'));
  dragSrcId = null;
}, EV);

// ── Edit modal ───────────────────────────────────────────────────────────────

act('openEditModal', function(id) {
  const tasks = (appState && appState.plan && appState.plan.tasks) || [];
  const t = tasks.find(x => x.id === id);
  if (!t) { toast('Task #' + id + ' not found', 'err'); return; }
  document.getElementById('modalTaskId').value   = t.id;
  document.getElementById('modalTitle_').value   = t.title || '';
  document.getElementById('modalDesc').value     = t.description || '';
  document.getElementById('modalPriority').value = t.priority || 0;
  document.getElementById('modalDeps').value     = (t.depends_on && t.depends_on.length) ? t.depends_on.join(',') : '';
  const mmEl = document.getElementById('modalMaxMinutes');
  if (mmEl) mmEl.value = t.max_minutes || 0;
  // The requirements it implements (Task 20460): a deferred list, unsent
  // unless changed.
  const rq = document.getElementById('modalReqs');
  rq.style.display = 'none';
  delete rq.dataset.ids;
  panelAct('taskreqs', 'pick', t.id, t.requirements || []);
  openOverlay('modal-overlay', {dismiss: closeModal, focus: '#modalTitle_'});
}, NUM);

act('closeModal', function() {
  // Before the overlay closes, not after: cancelEditDictation dismisses the
  // "apply what you said" chooser, which sits on top of this modal, and the
  // overlay stack has to unwind innermost-first or the focus it hands back
  // goes to a dialog that is already hidden (Task 20302).
  if (typeof cancelEditDictation === 'function') cancelEditDictation();
  closeOverlay('modal-overlay');
});

// ── Task details modal (read-only execution view) ──────────────────────────

let _tdCurrentId = null;

window.openTaskDetails = function(id) {
  _tdCurrentId = id;
  const overlay = document.getElementById('td-overlay');
  const body    = document.getElementById('td-body');
  if (!overlay || !body) return;
  body.innerHTML = '<div class="td-empty">Loading…</div>';
  openOverlay(overlay, {dismiss: closeTaskDetails});
  routeTask = id;
  syncURL();
  // Independent of the details call and of _tdLoadReproductions: attachability
  // is a property of the *live* executor session, not of the stored task, so it
  // must not wait on — or be skipped by a failure of — either (Task 20265).
  _atLoadInfo(id);
  fetch(pUrl('/api/tasks/'+id+'/details'), {credentials:'same-origin'})
    .then(r => r.json())
    .then(d => {
      if (!d || !d.ok) { body.innerHTML = '<div class="td-empty">'+esc(d && d.error || 'Failed to load task details')+'</div>'; return; }
      _renderTaskDetails(d);
    })
    .catch(() => { body.innerHTML = '<div class="td-empty">Request failed</div>'; });
};

// Leaves an open sandbox terminal alone (Task 20265). The two are independent
// modals: the terminal is a live session the reader deliberately opened, and
// tearing it down because they dismissed the task summary behind it would drop
// the output they opened it to watch.
act('closeTaskDetails', function() {
  closeOverlay('td-overlay');
  _tdCurrentId = null;
  // Closing them undoes their opening (Task 20534): Back on the entry their
  // opening pushed, or the address without the task.
  const back = routed && routeTask && taskEntry === routeTask;
  routeTask = taskEntry = 0;
  if (back) {
    selfBack = true;
    history.back();
  } else syncURL(true);
});

act('taskDetailsEditCurrent', function() {
  const id = _tdCurrentId;
  closeTaskDetails();
  if (id) openEditModal(id);
});

// ── Reproduction (Task 20221) ─────────────────────────────────────────────
//
// The provenance call is cheap and runs when the modal opens; it decides
// whether the button is even pressable and supplies the tooltip explaining
// why not. That ordering matters: a Reproduce button that is always enabled
// and fails with "no recorded commit" on every host-run task would train
// people to ignore it, and the tasks it cannot answer for are the majority on
// a hub that has not adopted isolated executors yet.

// _tdOnHost mirrors orchestrator.RanOnHost: did this task's harness run as a
// process on the hub's own machine, with its filesystem and network?
//
// Either signal alone is enough. The two are written together and should always
// agree; a disagreement is exactly when the warning should fire rather than
// resolve to "fine". A task with no attribution at all — recorded before
// Task 20244 — is unknown, not host, because saying otherwise would
// retroactively accuse every historical task of touching the host.
function _tdOnHost(t) {
  if (!t) return false;
  return t.executor_kind === 'localprocess' ||
         (t.isolation === 'none' && !!t.executor_kind);
}

// _tdExecutorChip renders where a task ran, or nothing when that was never
// recorded. An unattributed task says so rather than defaulting to a
// reassuring value.
// A pool's runner (Task 20486) is named by its pool and its own name: its
// executor id is an ephemeral agent's, which says nothing to anyone.
function _tdExecutorChip(t) {
  if (!t || (!t.executor_id && !t.executor_kind)) return '';
  const onHost = _tdOnHost(t), pool = t.executor_pool;
  const title = onHost
    ? 'This task ran as a process on the hub host, sharing its filesystem and network — no sandbox boundary.'
    : 'Executor this task was placed on when it started.';
  return '<span class="td-chip'+(onHost ? ' host' : '')+'" title="'+esc(title)+'">'+
         (onHost ? '⚠ Host' : pool ? 'Pool' : 'Executor')+'<strong>'+esc(pool ? pool+' / '+t.executor_runner : t.executor_id || t.executor_kind)+'</strong></span>';
}

function _tdVerdictChip(v) {
  const known = ['identical','equivalent','divergent','inconclusive'];
  const cls = known.indexOf(v) >= 0 ? v : 'inconclusive';
  return '<span class="td-verdict '+cls+'">'+esc(v||'inconclusive')+'</span>';
}

function _tdRenderReproductions(list) {
  const host = document.getElementById('td-repro-list');
  if (!host) return;
  if (!list || !list.length) {
    host.innerHTML = '<div class="td-empty">This task has never been reproduced.</div>';
    return;
  }
  host.innerHTML = list.map(r => {
    const c = r.comparison || {};
    let files = '';
    if (c.files_differing && c.files_differing.length) {
      files = '<div class="td-repro-when">'+c.files_differing.length+' file(s) differ</div>';
    }
    return '<div class="td-repro-row">'+
      '<div class="td-repro-head">'+_tdVerdictChip(r.verdict)+
        '<span class="td-repro-when">'+esc(_fmtDateTime(r.created_at))+
        (r.executor_kind ? ' · '+esc(r.executor_kind) : '')+'</span></div>'+
      '<div class="td-repro-reason">'+esc(r.reason||'')+'</div>'+files+
      (r.error ? '<div class="td-repro-warn">'+esc(r.error)+'</div>' : '')+
    '</div>';
  }).join('');
}

function _tdLoadReproductions(id) {
  const btn = document.getElementById('td-reproduce-btn');
  if (btn) { btn.disabled = true; btn.title = 'Checking whether this task can be reproduced…'; }

  fetch(pUrl('/api/tasks/'+id+'/provenance'), {credentials:'same-origin'})
    .then(r => r.json())
    .then(d => {
      if (!btn || _tdCurrentId !== id) return;
      const ok = !!(d && d.ok && d.reproducible);
      btn.disabled = !ok;
      btn.title = (d && d.reason) || 'Reproduce this task in a fresh sandbox and compare the commit';
      const note = document.getElementById('td-repro-note');
      if (note && d) {
        const warns = (d.provenance && d.provenance.warnings) || [];
        note.innerHTML = '<div class="td-repro-reason">'+esc(d.reason||'')+'</div>'+
          warns.map(wm => '<div class="td-repro-warn">'+esc(wm)+'</div>').join('');
      }
    })
    .catch(() => {});

  fetch(pUrl('/api/tasks/'+id+'/reproductions'), {credentials:'same-origin'})
    .then(r => r.json())
    .then(d => { if (_tdCurrentId === id) _tdRenderReproductions(d && d.reproductions); })
    .catch(() => {});
}

// Reproducing a task is deferred/reproduce.js (Task 20496), fetched on the
// first press: opening a task's details fetches no script.
ACTIONS.taskDetailsReproduce = () => panelAct('reproduce', 'run', _tdCurrentId, _tdLoadReproductions);

function _fmtDateTime(s) {
  if (!s) return '';
  const d = new Date(s);
  if (isNaN(d.getTime())) return s;
  return d.toLocaleString();
}

function _fmtDuration(start, end) {
  if (!start) return '';
  const s = new Date(start).getTime();
  const e = end ? new Date(end).getTime() : Date.now();
  if (isNaN(s) || isNaN(e) || e < s) return '';
  const ms = e - s;
  const sec = Math.round(ms/1000);
  if (sec < 60) return sec + 's';
  const m = Math.floor(sec/60), rs = sec%60;
  if (m < 60) return m + 'm ' + rs + 's';
  const h = Math.floor(m/60), rm = m%60;
  return h + 'h ' + rm + 'm';
}

function _resultSectionLabel(status) {
  if (status === 'failed' || status === 'timed_out') return { cls:'fail', label:'Failure summary' };
  if (status === 'skipped')                          return { cls:'skip', label:'Skip reason' };
  if (status === 'done')                             return { cls:'done', label:'Execution summary' };
  return { cls:'', label:'Latest result' };
}

function _renderTaskDetails(d) {
  const t = d.task || {};
  const body = document.getElementById('td-body');
  document.getElementById('td-title').textContent = 'Task #'+t.id+': '+(t.title||'');

  const status = t.status || 'pending';
  const chips = [];
  chips.push('<span class="td-chip">Status<strong>'+esc(status)+'</strong></span>');
  if (t.priority) chips.push('<span class="td-chip">Priority<strong>P'+t.priority+'</strong></span>');
  if (t.role)     chips.push('<span class="td-chip">Role<strong>'+esc(t.role)+'</strong></span>');
  if (t.assignee) chips.push('<span class="td-chip">Assignee<strong>'+esc(t.assignee)+'</strong></span>');
  if (t.depends_on && t.depends_on.length) chips.push('<span class="td-chip">Deps<strong>#'+t.depends_on.join(', #')+'</strong></span>');
  if (t.tags && t.tags.length) chips.push('<span class="td-chip">Tags<strong>'+t.tags.map(esc).join(', ')+'</strong></span>');
  if (t.requirements && t.requirements.length) chips.push('<span class="td-chip">Implements<strong>R-'+t.requirements.map(Number).join(', R-')+'</strong></span>');
  if (t.estimated_minutes) chips.push('<span class="td-chip">Est<strong>'+t.estimated_minutes+'m</strong></span>');
  if (t.actual_minutes)    chips.push('<span class="td-chip">Actual<strong>'+t.actual_minutes+'m</strong></span>');
  if (t.max_minutes)       chips.push('<span class="td-chip" title="Per-task timeout override. 0 = inherits project default.">Timeout<strong>'+t.max_minutes+'m</strong></span>');
  if (t.fail_count)        chips.push('<span class="td-chip">Failures<strong>'+t.fail_count+'</strong></span>');
  if (t.heal_attempts)     chips.push('<span class="td-chip">Heal attempts<strong>'+t.heal_attempts+'</strong></span>');
  // Where the task ran (Task 20244). The host case is styled as a warning
  // rather than as one more grey chip: the hub's claim is that it never spawns
  // a harness on the host, so a task that did is the one thing on this row an
  // operator must not be able to scroll past.
  chips.push(_tdExecutorChip(t));
  if (t.isolation) chips.push('<span class="td-chip'+(_tdOnHost(t) ? ' host' : '')+'" title="Isolation boundary the executor advertised when this task was placed.">Isolation<strong>'+esc(t.isolation)+'</strong></span>');
  if (t.write_back_branch) chips.push('<span class="td-chip" title="Branch an isolated executor left this task\'s work on. Local runs commit into the working tree and have no branch.">Branch<strong>'+esc(t.write_back_branch)+'</strong></span>');
  if (t.write_back_commit) chips.push('<span class="td-chip" title="'+esc(t.write_back_commit)+'">Commit<strong>'+esc(t.write_back_commit.slice(0,12))+'</strong></span>');
  if (t.started_at)        chips.push('<span class="td-chip">Started<strong>'+esc(_fmtDateTime(t.started_at))+'</strong></span>');
  if (t.completed_at)      chips.push('<span class="td-chip">Completed<strong>'+esc(_fmtDateTime(t.completed_at))+'</strong></span>');
  const dur = _fmtDuration(t.started_at, t.completed_at);
  if (dur) chips.push('<span class="td-chip">Duration<strong>'+esc(dur)+'</strong></span>');

  let html = '<div class="td-meta">'+chips.join('')+'</div>';

  // Background work the agent left running (Task 20205). Placed above the
  // result, because when it is present it qualifies everything below it: a
  // result written while the work was still running describes something that
  // had not happened yet.
  if (t.background && t.background.state) {
    const bg = t.background;
    const n = bg.detected || 0;
    const procs = n + ' process' + (n === 1 ? '' : 'es');
    let cls, head, note;
    if (bg.state === 'waiting') {
      cls = 'warn'; head = 'Background work running';
      note = 'This task is still waiting for ' + procs + ' its agent started. ' +
             'It is not finished, whatever its status shows.';
    } else if (bg.state === 'abandoned') {
      cls = 'fail'; head = 'Background work never finished';
      note = 'The agent reported completion while ' + procs + ' it started were still ' +
             'running after ' + fmtDurationShort(bg.waited_seconds) + '. The task was not ' +
             'accepted as complete, and tasks depending on it are blocked.' +
             (bg.terminated ? ' ' + bg.terminated + ' process(es) were terminated so a retry ' +
              'cannot race the leftovers.' : '');
    } else {
      cls = ''; head = 'Background work';
      note = 'The agent left ' + procs + ' running; cloop waited ' +
             fmtDurationShort(bg.waited_seconds) + ' for them to finish before accepting the result.';
    }
    html += '<div class="td-section '+cls+'"><h3>'+esc(head)+'</h3>'+
      '<div class="td-text">'+esc(note)+'</div>'+
      (bg.commands && bg.commands.length
        ? '<div class="td-text"><code>'+bg.commands.map(esc).join('</code>, <code>')+'</code></div>'
        : '')+
      '</div>';
  }

  // The stored summary is a provider or harness refusal (Task 20224). Placed
  // above the result for the same reason as background work: it qualifies
  // everything below it. The "Result" section is about to render an error
  // message under a heading that implies it describes work, and the reader
  // needs to know that before they read it.
  if (t.abort && t.abort.class) {
    const ab = t.abort;
    const label = (typeof abortClassLabel === 'function') ? abortClassLabel(ab.class) : ab.class;
    if (ab.cleared) {
      html += '<div class="td-section"><h3>Ledger entry checked</h3>'+
        '<div class="td-text">This task was recorded as done on a '+esc(label)+
        ', so its summary below is not a description of work. It was verified anyway'+
        (ab.cleared_by ? ' by '+esc(ab.cleared_by) : '')+': '+esc(ab.cleared_note || '')+'</div>'+
        '</div>';
    } else if ((t.status || 'pending') !== 'done') {
      // Reopened by the ledger sweep, or by the hub when a run on an
      // executor recorded it done (Task 20555): already queued again.
      html += '<div class="td-section"><h3>Reopened</h3>'+
        '<div class="td-text">It was recorded as done, but its entire summary is a '+esc(label)+
        ', not a description of work. It is pending again, and the next run starts it.</div>'+
        (ab.evidence ? '<div class="td-text"><code>'+esc(ab.evidence)+'</code></div>' : '')+
        '</div>';
    } else {
      html += '<div class="td-section fail"><h3>This task never ran</h3>'+
        '<div class="td-text">Its entire recorded summary is a '+esc(label)+
        ', not a description of work, so the plan does not count it as done. '+
        'Reopen it to run the work for real, or — if a later task already did it — '+
        'record that from the task list so it stops blocking completion.</div>'+
        (ab.evidence ? '<div class="td-text"><code>'+esc(ab.evidence)+'</code></div>' : '')+
        '</div>';
    }
  }

  // A suspected node killer (Task 20391). Above the result, like an abort: it
  // says why the task failed, and why nothing will run it again on its own.
  if (t.quarantine && t.quarantine.kind) {
    const nodes = t.quarantine.nodes || [];
    const distinct = new Set(nodes.map(n => n.executor_id)).size;
    html += '<div class="td-section fail"><h3>Suspected node killer</h3>'+
      '<div class="td-text">'+distinct+' executor'+(distinct === 1 ? '' : 's')+
      ' went unreachable while this task was running, so it is held back: retries and '+
      'automatic resumes skip it. Reset it to pending to run it again.</div>'+
      (nodes.length ? '<ul>'+nodes.map(n => '<li><code>'+esc(n.executor_id || '')+'</code> unreachable '+
        esc(_fmtDateTime(n.lost_at))+'</li>').join('')+'</ul>' : '')+
      '</div>';
  }

  // The review gate's verdict (Task 20357). Above the result, like background
  // work: it says whether what the result describes ever left this machine.
  // Drawn by deferred/tdreview.js since Task 20496.
  if (t.review && t.review.verdict) html += '<div class="td-section" id="td-review"></div>';

  // What its agent is doing, where the project shows it (Task 20559):
  // deferred/thinking.js.
  if (status === 'in_progress' && appState && appState.expose_thinking) html += '<div class="td-section" id="td-think" data-task="'+t.id+'"></div>';

  if (t.description) {
    html += '<div class="td-section"><h3>Description</h3>'+
      '<div class="td-text" data-md>'+esc(t.description)+'</div></div>';
  }

  // Result / failure / skip section — driven by status.
  const lbl = _resultSectionLabel(status);
  if (t.result) {
    html += '<div class="td-section '+lbl.cls+'"><h3>'+lbl.label+'</h3>'+
      '<div class="td-text" data-md>'+esc(t.result)+'</div></div>';
  } else if (status === 'pending' || status === 'in_progress') {
    // No result yet — that's expected, not an error.
  } else {
    html += '<div class="td-section '+lbl.cls+'"><h3>'+lbl.label+'</h3>'+
      '<div class="td-empty">No summary recorded for this task.</div></div>';
  }

  if (t.failure_diagnosis) {
    html += '<div class="td-section fail"><h3>AI failure diagnosis</h3>'+
      '<div class="td-text" data-md>'+esc(t.failure_diagnosis)+'</div></div>';
  }

  // Attachments (Task 20428) and input files (Task 20511): drawn by a
  // deferred panel, fetched for a task that has some or for someone who may
  // add them.
  const files = t.attachment_count || can('task.mutate');
  if (files) html += '<div class="td-section" id="td-files"><h3>Attachments ('+(t.attachment_count||0)+')</h3><div class="td-empty">Loading…</div></div>';
  // What its runs' firewalls refused (Task 20437): deferred/network.js.
  if (d.network) html += '<div class="td-section" id="td-net"></div>';
  // The requirements gate's last check (Task 20461): deferred/reqgate.js.
  if (t.requirements_check) html += '<div class="td-section" id="td-reqgate"></div>';
  // The knowledge its runs cited (Task 20473): deferred/citations.js.
  const cites = d.citations || [];
  if (cites.length) html += '<div class="td-section" id="td-cite"></div>';

  if (t.annotations && t.annotations.length) {
    const annos = t.annotations.slice().reverse().map(a => {
      const when = a.timestamp ? _fmtDateTime(a.timestamp) : '';
      return '<div class="td-anno"><div class="td-anno-head">'+esc(a.author||'')+(when?' · '+esc(when):'')+'</div>'+
        '<div data-md>'+esc(a.text||'')+'</div></div>';
    }).join('');
    html += '<div class="td-section"><h3>Annotations ('+t.annotations.length+')</h3>'+annos+'</div>';
  }

  // The end of an output too long to show whole may begin inside a code block,
  // so it is not drawn as Markdown.
  if (d.live_body) {
    html += '<div class="td-section"><h3>Live output'+
      (d.live_path ? ' <span class="td-trunc-note">'+esc(d.live_path)+'</span>' : '')+'</h3>'+
      '<div class="td-pre"'+(d.live_truncated ? '' : ' data-md')+'>'+esc(d.live_body)+'</div>'+
      (d.live_truncated ? '<div class="td-trunc-note">Output truncated; tail shown.</div>' : '')+'</div>';
  }

  if (d.artifact_body) {
    html += '<div class="td-section"><h3>Output log'+
      (d.artifact_path ? ' <span class="td-trunc-note">'+esc(d.artifact_path)+'</span>' : '')+'</h3>'+
      '<div class="td-pre"'+(d.artifact_truncated ? '' : ' data-md')+'>'+esc(d.artifact_body)+'</div>'+
      (d.artifact_truncated ? '<div class="td-trunc-note">Output truncated; tail shown.</div>' : '')+'</div>';
  } else if (!d.live_body && (status === 'done' || status === 'failed' || status === 'timed_out')) {
    html += '<div class="td-section"><h3>Output log</h3>'+
      '<div class="td-empty">No persisted artifact for this task.</div></div>';
  }

  if (t.links && t.links.length) {
    const items = t.links.map(l => '<div class="td-link-row">• ' + (safeURL(l.url)
      ? '<a href="'+esc(l.url)+'" target="_blank" rel="noopener">'+esc(l.label||l.url)+'</a>'
      : '<span title="'+esc(l.url)+'">'+esc(l.label||l.url)+'</span>') +
      ' <span class="td-trunc-note">['+esc(l.kind||'link')+']</span></div>').join('');
    html += '<div class="td-section"><h3>Links</h3>'+items+'</div>';
  }

  // Reproduction (Task 20221). Rendered as an empty shell here and filled by
  // _tdLoadReproductions, because both of its fetches are independent of the
  // details call and must not delay the rest of the modal.
  html += '<div class="td-section"><h3>Reproduction</h3>'+
    '<div id="td-repro-note"></div>'+
    '<div id="td-repro-list"><div class="td-empty">Loading…</div></div></div>';

  body.innerHTML = html;
  formatText(body.querySelectorAll('[data-md]'));
  if (liveView) liveView.section();
  _tdLoadReproductions(t.id);
  if (files) panelAct('attachments', 'show', t.id);
  if (d.network) panelAct('network', 'task', t.id);
  if (t.requirements_check) panelAct('reqgate', 'show', t.requirements_check);
  if (t.review && t.review.verdict) panelAct('tdreview', 'show', t.review);
  if (cites.length) panelAct('citations', 'show', cites);
}

// Triggered from the task list. Ignore clicks that originated on action
// buttons or the drag handle so existing edit/remove/status flows still work.
act('taskRowClick', function(e, id) {
  const t = e && e.target;
  if (t && t.closest) {
    if (t.closest('.task-actions') || t.closest('.drag-handle') || t.closest('a') || t.closest('button')) return;
  }
  openTaskDetails(id);
}, EV_NUM);

act('submitEditTask', function() {
  const id       = parseInt(document.getElementById('modalTaskId').value);
  const title    = document.getElementById('modalTitle_').value.trim();
  const desc     = document.getElementById('modalDesc').value.trim();
  const priority = parseInt(document.getElementById('modalPriority').value)||0;
  if (!title) { toast('Title is required', 'err'); return; }
  // Per-task max_minutes. 0 means "inherit project default" — send it through
  // so the server clears any prior override. Negative/NaN inputs are coerced
  // to 0 (the safest default) rather than being sent as garbage.
  const mmRaw  = document.getElementById('modalMaxMinutes');
  const mmVal  = mmRaw ? parseInt(mmRaw.value, 10) : NaN;
  const payload = {
    id,
    title,
    description: desc,
    priority,
    depends_on: parseDepsInput(document.getElementById('modalDeps').value),
  };
  if (Number.isFinite(mmVal) && mmVal >= 0) {
    payload.max_minutes = mmVal;
  }
  const rq = document.getElementById('modalReqs').dataset.ids;
  if (rq) payload.requirements = JSON.parse(rq);
  api(pUrl('/api/task/edit'), payload).then(d => {
    if (d.ok) { closeModal(); toast('Task updated', 'ok'); refreshState(); }
    else toast(d.error||'Edit failed', 'err');
  }).catch(() => toast('Request failed', 'err'));
});

// ── Sandbox attach terminal (Task 20265) ───────────────────────────────────
//
// A shell inside the sandbox a *running* task is executing in. Two independent
// questions decide whether the button is pressable, and the server answers
// both — in one call, while the details modal is still painting:
//
//   sandbox.attach  — may this caller enter a sandbox at all? Without it
//                     /attach/info answers non-2xx, and the button stays
//                     disabled rather than offering a click that 403s.
//   a live handle   — is this task running on an executor that supports
//                     sessions? A finished task, or one that ran as a process
//                     on the hub host, has nothing to enter. The server says
//                     which case it is in `reason`, and that string becomes
//                     the button's tooltip, so a disabled button always
//                     explains itself.
//
// The terminal the press opens is deferred/attach.js (Task 20534), fetched on
// the first Attach.

let _atInfo = null; // last /attach/info answer for the task in the details modal

// _atLoadInfo runs when the details modal opens, for the same reason
// _tdLoadReproductions does: a button that is always enabled and fails with
// "task 41 is not running on any executor" on every click is a button people
// learn to ignore, and on most tasks that is the honest answer.
function _atLoadInfo(id) {
  const btn = document.getElementById('td-attach-btn');
  _atInfo = null;
  if (btn) { btn.disabled = true; btn.title = 'Checking whether this task has an attachable sandbox…'; }

  fetch(pUrl('/api/tasks/' + id + '/attach/info'), {credentials:'same-origin'})
    .then(r => (r.ok ? r.json() : null))
    .then(d => {
      if (!btn || _tdCurrentId !== id) return;
      // A 403/404 means this account has no sandbox.attach at all. Say that
      // rather than leaving the "checking…" tooltip up forever.
      if (!d || !d.ok) {
        btn.disabled = true;
        btn.title = 'Attaching to a sandbox is not available for this account.';
        return;
      }
      _atInfo = d;
      btn.disabled = !d.attachable;
      btn.title = d.reason || (d.attachable
        ? 'Open a shell in this task\'s sandbox.'
        : 'This task has no attachable sandbox.');
    })
    .catch(() => {
      if (!btn || _tdCurrentId !== id) return;
      btn.disabled = true;
      btn.title = 'Attaching to a sandbox is not available right now.';
    });
}

// Deliberately does not close the task details modal behind it: the terminal is
// a side view of the task being read, and closing it has to return the reader
// to where they were.
act('taskDetailsAttach', function attach() {
  const id = _tdCurrentId;
  if (!id) return;
  // A refused handshake is invisible to the page, so a terminal the hub would
  // refuse for want of a recent sign-in asks first (Task 20448).
  if (_atInfo && _atInfo.reauth_required) return reauthAsk(_atInfo.reauth, () => (_atInfo.reauth_required = 0, attach()));
  panelAct('attach', 'open', id, _atInfo);
});

