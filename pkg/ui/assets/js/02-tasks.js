// ── Filter bar ───────────────────────────────────────────────────────────────

function _saveFilterState() {
  try { localStorage.setItem('cloop_filter_state', JSON.stringify(filterState)); } catch(e) {}
}

// Returns whether any filter is active.
function _filterActive() {
  return !!(filterState.q || filterState.status.length || filterState.tags.length || filterState.assignee || filterState.priority);
}

// Apply filterState to a task array; returns a new filtered array.
function applyFilters(tasks) {
  if (!tasks) return [];
  let result = tasks;
  const q = filterState.q ? filterState.q.toLowerCase() : '';
  if (q) result = result.filter(t => (t.title||'').toLowerCase().includes(q) || (t.description||'').toLowerCase().includes(q));
  if (filterState.status && filterState.status.length) {
    const ss = new Set(filterState.status);
    result = result.filter(t => ss.has(t.status || 'pending'));
  }
  if (filterState.tags && filterState.tags.length) {
    const ts = new Set(filterState.tags);
    result = result.filter(t => (t.tags||[]).some(tg => ts.has(tg)));
  }
  if (filterState.assignee) result = result.filter(t => (t.assignee||'') === filterState.assignee);
  if (filterState.priority) result = result.filter(t => String(t.priority) === filterState.priority);
  return result;
}

// Update the "N of M tasks" badge.
function updateFilterBadge(visible, total) {
  const badge = document.getElementById('filterBadge');
  if (!badge) return;
  badge.textContent = _filterActive() ? visible + ' of ' + total + ' tasks' : '';
}

// Sync all filter DOM inputs to the current filterState (called on page load).
function _restoreFilterInputs() {
  const qEl = document.getElementById('filterQ');
  if (qEl) qEl.value = filterState.q || '';
  document.querySelectorAll('.filter-status-cb').forEach(cb => {
    cb.checked = (filterState.status||[]).includes(cb.value);
  });
  const prEl = document.getElementById('filterPriority');
  if (prEl) prEl.value = filterState.priority || '';
  const asEl = document.getElementById('filterAssignee');
  if (asEl) asEl.value = filterState.assignee || '';
  // Tags are rebuilt dynamically via rebuildTagOptions().
}

// Rebuild tag checkboxes from current task list.
function rebuildTagOptions(tasks) {
  const panel = document.getElementById('filterTagsPanel');
  if (!panel) return;
  const tagSet = new Set();
  (tasks||[]).forEach(t => (t.tags||[]).forEach(tg => tagSet.add(tg)));
  const tags = [...tagSet].sort();
  if (!tags.length) {
    panel.innerHTML = '<span style="color:var(--muted);padding:4px 8px;display:block;font-size:11px">No tags</span>';
    return;
  }
  panel.innerHTML = tags.map(tag =>
    '<label class="filter-tag-item"><input type="checkbox" class="filter-tag-cb" value="'+esc(tag)+'" data-action-change="onFilterChange"'+
    ((filterState.tags||[]).includes(tag) ? ' checked' : '')+'> '+esc(tag)+'</label>'
  ).join('');
}

// Rebuild assignee dropdown from current task list.
function rebuildAssigneeOptions(tasks) {
  const sel = document.getElementById('filterAssignee');
  if (!sel) return;
  const people = [...new Set((tasks||[]).map(t => t.assignee||'').filter(Boolean))].sort();
  const cur = filterState.assignee || '';
  sel.innerHTML = '<option value="">Any</option>' +
    people.map(a => '<option value="'+esc(a)+'"'+(a===cur?' selected':'')+'>'+esc(a)+'</option>').join('');
}

act('onFilterChange', function() {
  const qEl = document.getElementById('filterQ');
  filterState.q = qEl ? qEl.value : '';
  filterState.status = Array.from(document.querySelectorAll('.filter-status-cb:checked')).map(cb => cb.value);
  filterState.tags   = Array.from(document.querySelectorAll('.filter-tag-cb:checked')).map(cb => cb.value);
  const asEl = document.getElementById('filterAssignee');
  filterState.assignee = asEl ? asEl.value : '';
  const prEl = document.getElementById('filterPriority');
  filterState.priority = prEl ? prEl.value : '';
  _saveFilterState();
  _updateFilterClearBtn();
  const tagCnt = document.getElementById('filterTagCount');
  if (tagCnt) tagCnt.textContent = filterState.tags.length ? '('+filterState.tags.length+') ' : '';
  // Re-render active panel.
  if (appState) {
    if (activeTab === 'tasks')    renderTasks(appState);
    if (activeTab === 'kanban')   panelIf('kanban', 'render');
    if (activeTab === 'deps')     panelIf('deps', 'redraw');
  }
  if (activeTab === 'timeline') loadTimeline();
});

act('clearFilters', function() {
  filterState = { q: '', status: [], tags: [], assignee: '', priority: '' };
  _saveFilterState();
  _restoreFilterInputs();
  document.querySelectorAll('.filter-tag-cb').forEach(cb => { cb.checked = false; });
  _updateFilterClearBtn();
  const tagCnt = document.getElementById('filterTagCount');
  if (tagCnt) tagCnt.textContent = '';
  if (appState) {
    if (activeTab === 'tasks')    renderTasks(appState);
    if (activeTab === 'kanban')   panelIf('kanban', 'render');
    if (activeTab === 'deps')     panelIf('deps', 'redraw');
  }
  if (activeTab === 'timeline') loadTimeline();
});

function _updateFilterClearBtn() {
  const btn = document.getElementById('filterClearBtn');
  if (btn) btn.style.display = _filterActive() ? '' : 'none';
}

act('toggleTagDropdown', function(e) {
  if (e) e.stopPropagation();
  const panel = document.getElementById('filterTagsPanel');
  const btn   = document.getElementById('filterTagToggle');
  if (!panel) return;
  const open = panel.classList.toggle('open');
  if (btn) {
    btn.classList.toggle('active', open);
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
  }
}, EV);

// Close tag dropdown when clicking outside.
document.addEventListener('click', function(e) {
  const wrap = document.getElementById('filterTagsWrap');
  if (wrap && !wrap.contains(e.target)) {
    const panel = document.getElementById('filterTagsPanel');
    const btn   = document.getElementById('filterTagToggle');
    if (panel) panel.classList.remove('open');
    if (btn) { btn.classList.remove('active'); btn.setAttribute('aria-expanded','false'); }
  }
});

// Show or hide the filter bar based on the active tab.
function _syncFilterBarVisibility(tabName) {
  const bar = document.getElementById('filterBar');
  if (bar) bar.style.display = FILTER_TABS.has(tabName) ? '' : 'none';
}

// ── Render tasks tab ─────────────────────────────────────────────────────────

// Only a task that has not started yet has a position in the run queue, so only
// those rows are draggable. A finished task's place is history and a running
// one has already left the queue — offering a drag handle on either is an
// affordance for something the scheduler cannot honour.
function isReorderable(t) {
  return (t.status || 'pending') === 'pending';
}

act('toggleCompletedTasks', function() {
  showCompletedTasks = !showCompletedTasks;
  const btn = document.getElementById('toggleCompletedBtn');
  if (btn) btn.textContent = showCompletedTasks ? 'Hide completed' : 'Show completed';
  // With no state the press used to change the label and nothing else, which
  // is what "I select Show completed and the completed tasks do not show"
  // looks like from the outside (Task 51). Read the state the page is
  // missing instead; render() comes back through here with the toggle already
  // set, so the press takes effect as soon as the answer lands.
  if (!appState) { requestFullState(); return; }
  renderTasks(appState);
});

function renderTasks(s) {
  const container = document.getElementById('taskListFull');
  const badge     = document.getElementById('taskCountBadge');
  if (!s || !s.plan || !s.plan.tasks || !s.plan.tasks.length) {
    badge.textContent = '';
    updateFilterBadge(0, 0);
    container.innerHTML = '<div class="empty-state"><h3>No tasks yet</h3><p>Add a task above, or run <code>cloop run --pm</code> to generate a task plan.</p></div>';
    return;
  }
  const byId = [...s.plan.tasks].sort((a,b) => a.id - b.id);
  const hidden  = ['done', 'skipped', 'failed', 'timed_out'];
  // Non-completed tasks (pending + in_progress) are ordered: running first,
  // highest priority first (lower priority value = higher priority), then
  // add time ascending (id ascending). Pinned tasks always float above all.
  const sortNonCompleted = (a, b) => {
    const ar = a.status === 'in_progress' ? 0 : 1;
    const br = b.status === 'in_progress' ? 0 : 1;
    if (ar !== br) return ar - br;
    const ap = (a.priority ?? 99);
    const bp = (b.priority ?? 99);
    if (ap !== bp) return ap - bp;
    return a.id - b.id;
  };
  let sorted;
  if (showCompletedTasks) {
    // Show completed: latest completed/in-progress tasks at the top by
    // completed_at/started_at, then truly pending tasks below sorted by the
    // non-completed rule (running first — none here — then priority, add time).
    const ts = t => {
      const v = t.completed_at || t.started_at;
      return v ? new Date(v).getTime() : 0;
    };
    const isRecent = t => hidden.includes(t.status) || t.status === 'in_progress';
    const recent  = byId.filter(t => !t.pinned && isRecent(t)).sort((a,b) => ts(b) - ts(a));
    const pending = byId.filter(t => !t.pinned && !isRecent(t)).sort(sortNonCompleted);
    sorted = [...byId.filter(t=>t.pinned), ...recent, ...pending];
  } else {
    const active = byId.filter(t => !t.pinned).sort(sortNonCompleted);
    sorted = [...byId.filter(t=>t.pinned), ...active];
  }
  // Publish the run queue for the drop handler. Pending rows appear here in
  // the same order pm.LessByExecutionOrder puts them in — pinned first, then
  // priority, then id — which is what makes this list both what the user sees
  // and what the orchestrator will run (Task 20299). It is taken from `sorted`
  // rather than `visible` deliberately: a search filter hides rows but must not
  // drop them out of the queue being rewritten, and moving a task to the
  // position of a visible target inside the full list lands it correctly in the
  // filtered view too.
  renderedQueue = sorted.filter(isReorderable).map(t => t.id);
  const done    = sorted.filter(t => t.status==='done').length;

  // Apply search/filter bar. When status filters are active they override the showCompleted toggle.
  let visible = applyFilters(sorted);
  if (!filterState.status.length) {
    visible = showCompletedTasks ? visible : visible.filter(t => !hidden.includes(t.status || 'pending'));
  }

  const hiddenCount = sorted.length - visible.length;
  badge.textContent = '(' + done + '/' + sorted.length + ' done' +
    (hiddenCount > 0 && !showCompletedTasks && !filterState.status.length ? ', ' + hiddenCount + ' hidden' : '') + ')';
  updateFilterBadge(visible.length, sorted.length);

  if (!visible.length) {
    const msg = _filterActive()
      ? '<div class="empty-state"><h3>No matching tasks</h3><p>Try adjusting your search or filters.</p></div>'
      : '<div class="empty-state"><h3>All tasks completed</h3><p>Click <strong>Show completed</strong> to view all tasks.</p></div>';
    container.innerHTML = msg;
    return;
  }

  container.innerHTML = visible.map(t => {
    const cls = t.status || 'pending';
    // A human review gate (Task 20477), or a kind this page does not know:
    // never work, so it gets the gate's row, not a task's buttons.
    const g = !!t.kind;
    const statusActions = g ? gateActs(t, s) : buildStatusActions(t);
    const tid = t.id;
    // A task blocked on background work gets the running treatment on the row
    // itself, so the list reads correctly at a glance: it is not finished.
    const bgCls = (t.background && t.background.state === 'waiting') ? ' has-background-waiting' : '';
    // A task whose recorded "work" is a provider refusal gets the row marked
    // too (Task 20224) — it is the opposite of finished, however it is filed.
    const abCls = isOpenAbortFinding(t) ? ' has-aborted-outcome' : '';
    // Drag affordances are attached per row rather than to every row: a done or
    // running task is not in the queue, so it is neither a source nor a drop
    // target, and a handle on it would promise a reorder that cannot happen.
    const canOrder = isReorderable(t);
    const dragAttrs = canOrder
      ? ' draggable="true" data-action-dragstart="onDragStart"'+
        ' data-action-dragover="onDragOver" data-action-dragleave="onDragLeave"'+
        ' data-action-drop="onDrop" data-action-dragend="onDragEnd"'
      : '';
    return '<div class="task-item '+esc(cls)+bgCls+abCls+(g?' gate':'')+'" data-task-id="'+tid+'"'+dragAttrs+' '+
      'data-action="taskRowClick" data-arg="'+tid+'" '+
      'style="cursor:pointer" '+
      'title="Click to view execution summary, output, and history">'+
      (canOrder
        ? '<div class="drag-handle" title="Drag to reorder — tasks run top to bottom">&#8597;</div>'
        : '<div class="drag-handle drag-handle-disabled" aria-hidden="true"></div>')+
      '<div class="task-icon">'+(g?'⏸':taskIcon(cls))+'</div>'+
      '<div class="task-body">'+
        '<div class="task-title">'+(t.pinned?'<span class="pin-badge" title="Pinned">📌</span> ':'')+esc(t.title)+'</div>'+
        (t.description ? '<div class="task-desc">'+esc(t.description)+'</div>' : '')+
        '<div class="task-meta">'+
          '<span>'+esc(g?gateWord(t,s):cls)+'</span>'+
          (t.role?'<span>'+esc(t.role)+'</span>':'')+
          (t.depends_on&&t.depends_on.length?'<span>deps: #'+t.depends_on.join(', #')+'</span>':'')+
          (t.tags&&t.tags.length?'<span class="task-tags">'+t.tags.map(function(tg){return '<span class="task-tag">'+esc(tg)+'</span>';}).join('')+'</span>':'')+
          fmtReqChips(t)+fmtSchedChip(t)+
          fmtTimeEstimate(t)+
          fmtReviewChip(t)+fmtGateChip(t)+
          fmtFilesChip(t)+
        '</div>'+
        fmtBackgroundWork(t)+
        fmtAbortedOutcome(t)+
        fmtTaskLinks(t)+
      '</div>'+
      '<div class="task-actions">'+
        statusActions+
        (!g && cls !== 'done' && cls !== 'in_progress'
          ? '<button class="act split"  title="AI-split into sub-tasks" data-action="splitTask" data-arg="'+tid+'">Split</button>' : '')+
        '<button class="act edit"   title="Edit"   data-action="openEditModal" data-arg="'+tid+'">Edit</button>'+
        '<button class="act remove" title="Remove" data-action="removeTask" data-arg="'+tid+'">Remove</button>'+
        priorityBadge(t.priority)+
        '<span style="font-size:11px;color:var(--muted)">#'+tid+'</span>'+
      '</div>'+
    '</div>';
  }).join('');
}

// gateWaits: the run stopped at this review gate (Task 20477) and nobody has
// approved it yet. gateWord says where a gate stands; gateActs offers Approve
// on a closed one — "& continue" where the run stopped at it — and Reopen.
function gateWaits(t, s) {
  const p = s && s.pause_reason;
  return s.status === 'paused' && !!p && p.task_id === t.id && t.status === 'pending' && !t.approved;
}
function gateWord(t, s) {
  return 'review gate · ' + (t.status === 'skipped' ? 'bypassed' : t.status === 'done' || t.approved ? 'approved' :
    gateWaits(t, s) ? 'waiting for review' : 'the run stops here');
}
function gateActs(t, s) {
  return t.status === 'pending' && !t.approved
    ? '<button class="act done" data-action="approveGate" data-arg="'+t.id+'">'+(gateWaits(t, s) ? 'Approve &amp; continue' : 'Approve')+'</button>'
    : '<button class="act reset" data-action="setStatus" data-arg="'+t.id+'" data-arg-status="pending">Reopen</button>';
}

// fmtBackgroundWork renders work an agent left running after it claimed the
// task was finished (Task 20205).
//
// It is a row of its own rather than another chip in .task-meta because of
// what it means: a task with work still running is not finished, whatever its
// status says, and the next task probably should not be reading its output
// yet. That deserves to be legible at a glance in the list, not folded in
// among the tags and time estimates.
function fmtBackgroundWork(t) {
  const bg = t && t.background;
  if (!bg || !bg.state) return '';
  const names = (bg.commands && bg.commands.length)
    ? bg.commands.map(esc).join(', ') : '';
  const n = bg.detected || 0;
  const procs = n + ' background process' + (n === 1 ? '' : 'es');
  const waited = bg.waited_seconds ? fmtDurationShort(bg.waited_seconds) : '';
  let cls, glyph, text, tip;

  if (bg.state === 'waiting') {
    cls = 'bg-waiting';
    glyph = '⏳';
    text = 'Waiting for ' + procs + ' the agent left running';
    tip = 'This task is not finished: work it started is still running' +
          (names ? ' (' + names + ')' : '') + '.';
  } else if (bg.state === 'abandoned') {
    cls = 'bg-abandoned';
    glyph = '⚠';
    text = procs + ' still running after ' + waited + ' — task not complete';
    tip = 'The agent reported completion while work it started was still running' +
          (names ? ' (' + names + ')' : '') +
          (bg.terminated ? '. ' + bg.terminated + ' terminated' : '') +
          '. Dependent tasks are blocked.';
  } else {
    cls = 'bg-drained';
    glyph = '⏱';
    text = 'Waited ' + waited + ' for ' + procs;
    tip = 'The agent left work running; cloop waited for it to finish' +
          (names ? ' (' + names + ')' : '') + '.';
  }
  return '<div class="task-background ' + cls + '" title="' + esc(tip) + '">' +
    '<span class="bg-glyph">' + glyph + '</span>' + esc(text) +
    (names ? '<span class="bg-cmds">' + names + '</span>' : '') +
    '</div>';
}

// fmtReviewChip marks a task the review gate looked at (Task 20357); a task it
// kept from being published is marked in red, since its work never left.
function fmtReviewChip(t) {
  const r = t && t.review;
  if (!r || !r.verdict) return '';
  const txt = r.blocked ? 'review: not published' : (r.verdict === 'approved' ? 'reviewed ✓' : 'review: ' + r.verdict.replace('_', ' '));
  return '<span' + (r.blocked ? ' style="color:var(--red)"' : '') + ' title="' +
    esc('Review gate' + (r.model ? ' (' + r.model + ')' : '') + ': ' + r.verdict.replace('_', ' ')) + '">🔍 ' + esc(txt) + '</span>';
}

// fmtGateChip marks a task the requirements gate checked (Task 20461): red when
// its requirements kept it from being done, and a regression named.
function fmtGateChip(t) {
  const c = t && t.requirements_check;
  if (!c || !c.outcome) return '';
  const bad = c.outcome === 'unmet', reg = (c.requirements || []).some(v => v.regression);
  return '<span' + (bad ? ' style="color:var(--red)"' : '') + ' title="Requirements gate">🧾 requirements ' +
    (bad ? 'unmet' : 'met') + (reg ? ' · regression' : '') + '</span>';
}

// fmtReqChips names the requirements a task implements (Task 20460); one
// pressed opens in the Requirements tab.
function fmtReqChips(t) {
  return t && t.requirements && t.requirements.length ? '<span class="task-tags">' + t.requirements.map(id =>
    '<span class="task-tag" role="button" tabindex="0" title="A requirement this task implements" data-action="openRequirement" data-arg="' +
    (+id) + '">R-' + (+id) + '</span>').join('') + '</span>' : '';
}
act('openRequirement', function(id) {
  switchTab('requirements');
  panelAct('requirements', 'show', id);
}, NUM);

// fmtSchedChip marks a task a schedule's firing created (Task 20546); pressed,
// it opens the Schedules section on that schedule (deferred/schedules.js).
const fmtSchedChip = t => t && t.schedule_id ? '<span class="task-tag" role="button" tabindex="0" title="Created by a schedule' +
  '; open it" data-action="openSchedule" data-arg="' + esc(t.schedule_id) + '">⏱ schedule</span>' : '';
ACTIONS.openSchedule = function() { panelAct('schedules', 'focus', this.dataset.arg); };
ACTIONS.toggleSchedules = () => panelAct('schedules', 'toggle');

// fmtFilesChip counts the files a task's runs attached (Task 20428); its
// details list them.
function fmtFilesChip(t) {
  return t && t.attachment_count ? '<span title="Attached files — open the task to see them">📎 ' + t.attachment_count + '</span>' : '';
}

// fmtDurationShort renders a second count as the coarsest useful unit.
function fmtDurationShort(seconds) {
  const s = Math.max(0, Math.round(seconds || 0));
  if (s < 60) return s + 's';
  if (s < 3600) return Math.round(s / 60) + 'm';
  const h = Math.floor(s / 3600);
  const m = Math.round((s % 3600) / 60);
  return m ? h + 'h ' + m + 'm' : h + 'h';
}

function fmtTimeEstimate(t) {
  const est = t.estimated_minutes || 0;
  const act = t.actual_minutes || 0;
  if (!est && !act) return '';
  let s = '';
  if (est > 0) s += 'est: ' + est + 'm';
  if (act > 0) {
    if (s) s += ' / ';
    s += 'actual: ' + act + 'm';
    if (est > 0) {
      const variance = Math.round((act - est) / est * 100);
      const sign = variance >= 0 ? '+' : '';
      s += ' (' + sign + variance + '%)';
    }
  }
  return '<span title="Time estimate vs actual">⏱ ' + s + '</span>';
}

function fmtTaskLinks(t) {
  if (!t.links || !t.links.length) return '';
  const kindIcon = { ticket: '🎫', pr: '🔀', doc: '📄', artifact: '📦' };
  const items = t.links.map(function(lnk) {
    const icon = kindIcon[lnk.kind] || '🔗';
    const label = lnk.label || lnk.url;
    const attrs = ' class="task-link-item" title="['+esc(lnk.kind)+'] '+esc(lnk.url)+'">'+icon+' '+esc(label);
    // A link only over http(s): a task's links are the workload's to write.
    return safeURL(lnk.url)
      ? '<a href="'+esc(lnk.url)+'" target="_blank" rel="noopener"'+attrs+'</a>'
      : '<span'+attrs+'</span>';
  });
  return '<div class="task-links">'+items.join('')+'</div>';
}

// abortClassLabel turns an AbortClass into something an operator reads without
// consulting the source.
function abortClassLabel(cls) {
  switch (cls) {
    case 'usage_limit':     return 'provider usage limit';
    case 'model_limit':     return 'model limit';
    case 'quota_exceeded':  return 'provider quota exhausted';
    case 'auth_refused':    return 'credentials rejected';
    case 'harness_refused': return 'agent harness refused to start';
    case 'zero_artifact':   return 'no output produced';
    case 'no_evidence':     return 'no evidence of work';
    case 'empty_output':    return 'provider returned nothing';
    default:                return cls || 'aborted';
  }
}

// fmtAbortedOutcome renders a task whose stored summary is a provider or
// harness refusal rather than work (Task 20224).
//
// Until now the only place this was visible was `cloop task audit-ledger` on
// the CLI, which nothing and nobody ran — so fourteen tasks sat in this
// project's own list looking finished, three of them for features that were
// never written. It gets its own row for the same reason background work does:
// the status says done and the status is wrong, and that has to be legible
// without opening the task.
function fmtAbortedOutcome(t) {
  const ab = t && t.abort;
  if (!ab || !ab.class) return '';
  const label = abortClassLabel(ab.class);
  if (ab.cleared) {
    const note = ab.cleared_note || 'verified present';
    return '<div class="task-abort ab-cleared" title="' +
      esc('Recorded done on a ' + label + ', but the work was verified to exist: ' + note) + '">' +
      '<span class="ab-glyph">✓</span>Ledger entry checked — ' + esc(note) +
      '</div>';
  }
  // Only a task still filed as done is an open finding. Once reopened it is
  // pending and already queued to run, so the record becomes history — worth
  // showing (it explains why a task that looked finished is back in the queue)
  // but not worth shouting about.
  if (!isOpenAbortFinding(t)) {
    return '<div class="task-abort ab-cleared" title="' +
      esc('This task was recorded as done on a ' + label + ' and has been reopened, so the work can run.') + '">' +
      '<span class="ab-glyph">↻</span>Reopened — had been recorded on a ' + esc(label) +
      '</div>';
  }
  const reason = ab.reason || label;
  return '<div class="task-abort ab-open" title="' +
    esc('This task\'s entire recorded summary is a ' + label + ': "' + (ab.evidence || reason) +
        '". It never ran, so the plan may not count it as done.') + '">' +
    '<span class="ab-glyph">⚠</span>Never ran — recorded on a ' + esc(label) +
    (ab.evidence ? '<span class="ab-evidence">' + esc(ab.evidence) + '</span>' : '') +
    '</div>';
}

// isOpenAbortFinding reports whether a task is still *filed as finished* on a
// refusal — the only state in which the two verdicts mean anything. This is the
// same condition pm.Plan.UnverifiedAborts uses to block completion, so the
// badge and the orchestrator agree about what counts as open.
function isOpenAbortFinding(t) {
  return !!(t && t.abort && t.abort.class && !t.abort.cleared && (t.status || 'pending') === 'done');
}

function buildStatusActions(t) {
  const cls = t.status || 'pending';
  let btns = '';
  // A task recorded as done on a refusal needs the two verdicts the audit
  // exists to collect, offered before the ordinary status buttons: run it for
  // real, or record that a later task already did and stop flagging it.
  if (isOpenAbortFinding(t)) {
    btns += '<button class="act reopen" title="Reset to pending so the work actually runs" ' +
            'data-action="reopenAbortedTask" data-arg="'+t.id+'">Reopen</button>';
    btns += '<button class="act keep" title="Record that the work exists despite the refusal summary" ' +
            'data-action="clearAbortedTask" data-arg="'+t.id+'">Keep</button>';
  }
  const set = (s, c, label) => '<button class="act ' + c + '" data-action="setStatus" data-arg="' + t.id + '" data-arg-status="' + s + '">' + label + '</button>';
  if (cls !== 'done')        btns += set('done', 'done', 'Done');
  if (cls !== 'skipped')     btns += set('skipped', 'skip', 'Skip');
  if (cls !== 'failed')      btns += set('failed', 'fail', 'Fail');
  if (cls !== 'pending')     btns += set('pending', 'reset', 'Reset');
  return btns;
}

