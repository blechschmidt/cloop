// ── Keyboard shortcuts & Command Palette ─────────────────────────────────────

// Maps 1-9 to tab names in left-to-right order.
const TAB_KEYS = ['overview','tasks','kanban','timeline','kb','deps','risk-matrix','analytics','chat'];

// ── Single source of truth for all keyboard shortcuts ───────────────────────
// The help modal, the command palette hints, and the global keydown handler
// all derive from this object. Adding a new shortcut here keeps everything in
// sync — never hard-code shortcut strings elsewhere.
//
// The two Project groups hold the keys that act on an open project. With none
// open they do nothing, and the help leaves them out (Task 20508), as the tab
// bar leaves out the tabs they go to.
const KEYBOARD_SHORTCUTS = {
  General: [
    { keys: ['Ctrl', 'K'], description: 'Open command palette' },
    { keys: ['?'], description: 'Show this keyboard shortcut help' },
    { keys: ['Esc'], description: 'Close modal / palette / clear focus' },
    { keys: ['/'], description: 'Focus search filter bar' },
    { keys: ['r'], description: 'Refresh the open project, or the project list' },
    { keys: ['t'], description: 'Toggle dark/light theme' },
  ],
  'Project tabs': [
    { keys: ['1'], description: 'Go to Overview tab' },
    { keys: ['2'], description: 'Go to Tasks tab' },
    { keys: ['3'], description: 'Go to Kanban tab' },
    { keys: ['4'], description: 'Go to Timeline tab' },
    { keys: ['5'], description: 'Go to Knowledge Base tab' },
    { keys: ['6'], description: 'Go to Dependencies tab' },
    { keys: ['7'], description: 'Go to Risk Matrix tab' },
    { keys: ['8'], description: 'Go to Analytics tab' },
    { keys: ['9'], description: 'Go to Chat tab' },
  ],
  'Project tasks': [
    { keys: ['n'], description: 'New task (focus title field)' },
    { keys: ['Ctrl', 'Enter'], description: 'Add the task from its description box' },
    { keys: ['j'], description: 'Move focus down through tasks' },
    { keys: ['k'], description: 'Move focus up through tasks' },
    { keys: ['Enter'], description: 'Edit focused task' },
    { keys: ['h'], description: 'Move focused kanban card to previous column' },
    { keys: ['l'], description: 'Move focused kanban card to next column' },
  ],
};

// Helper to render a single key combo (e.g. ['Ctrl','K']) as kbd elements.
function _formatShortcutKeys(keys) {
  return keys.map((k, i) => {
    const sep = i > 0 ? '<span class="help-key-sep">+</span>' : '';
    return sep + '<kbd>' + esc(k) + '</kbd>';
  }).join('');
}

// All commands registered in the palette. g marks one that is about the hub
// and offered always. Every other is about the open project — its tabs, its
// tasks, its run — and offered only while one is open (Task 20508): chosen
// with none, Start run and Stop run acted on the hub's own project, which
// nobody had picked.
const CMD_REGISTRY = [
  { label:'Overview',        icon:'🏠', shortcut:'1', action:()=>switchTab('overview') },
  { label:'Tasks',           icon:'📋', shortcut:'2', action:()=>switchTab('tasks') },
  { label:'Kanban',          icon:'🗂', shortcut:'3', action:()=>switchTab('kanban') },
  { label:'Timeline',        icon:'📅', shortcut:'4', action:()=>switchTab('timeline') },
  { label:'Knowledge Base',  icon:'📚', shortcut:'5', action:()=>switchTab('kb') },
  { label:'Dependencies',    icon:'🔗', shortcut:'6', action:()=>switchTab('deps') },
  { label:'Risk Matrix',     icon:'⚠️', shortcut:'7', action:()=>switchTab('risk-matrix') },
  { label:'Analytics',       icon:'📊', shortcut:'8', action:()=>switchTab('analytics') },
  { label:'Chat',            icon:'💬', shortcut:'9', action:()=>switchTab('chat') },
  { label:'Assistant',       icon:'🤖', shortcut:'',  action:()=>switchTab('assistant') },
  { label:'Requirements',    icon:'☑️', shortcut:'',  action:()=>switchTab('requirements') },
  { label:'Knowledge',       icon:'📖', shortcut:'',  action:()=>switchTab('knowledge') },
  { g:1, label:'Projects',   icon:'📁', shortcut:'',  action:()=>switchTab('projects') },
  { g:1, label:'Executors',  icon:'🖥', shortcut:'',  action:()=>switchTab('executors') },
  { g:1, label:'Settings',   icon:'⚙️', shortcut:'',  action:()=>switchTab('settings') },
  { g:1, label:'Show keyboard shortcuts', icon:'⌨️', shortcut:'?',  action:()=>openHelpModal() },
  { g:1, label:'Toggle dark/light theme', icon:'🌓', shortcut:'t',  action:()=>toggleTheme() },
  { g:1, label:'Focus search filter',     icon:'🔍', shortcut:'/',  action:()=>focusSearchFilter() },
  { label:'Brainstorm ideas',icon:'💡', shortcut:'',   action:()=>{ switchTab('tasks'); setTimeout(()=>{ const el=document.getElementById('suggestPanel'); if(el && el.style.display==='none'){ toggleSuggestPanel(); } },100); } },
  { g:1, label:'Refresh',    icon:'🔄', shortcut:'r',  action:()=>refreshState() },
  { label:'New task',        icon:'➕', shortcut:'n',  action:()=>{ switchTab('tasks'); setTimeout(()=>{ const el=document.getElementById('newTaskTitle'); if(el){el.focus();} },100); } },
  { label:'Start run',       icon:'▶️', shortcut:'',   action:()=>apiRun() },
  { label:'Stop run',        icon:'⏹', shortcut:'',   action:()=>apiStop() },
  { label:'Add task',        icon:'✏️', shortcut:'',   action:()=>{ switchTab('tasks'); setTimeout(()=>{ const el=document.getElementById('newTaskTitle'); if(el){el.focus();} },100); } },
  { label:'Run plan',        icon:'🚀', shortcut:'',   action:()=>apiRun() },
  { label:'Reset session',   icon:'🗑', shortcut:'',   action:()=>panelAct('settings','confirmReset') },
];
// What the palette offers now.
const cmdList = () => CMD_REGISTRY.filter(c => c.g || !noneOpen());

// ── Help modal (keyboard shortcuts cheat sheet) ─────────────────────────────
let helpOpen = false;

function _renderHelpModalBody() {
  const body = document.getElementById('help-modal-body');
  if (!body) return;
  let html = '';
  for (const [category, rows] of Object.entries(KEYBOARD_SHORTCUTS)) {
    if (noneOpen() && category.startsWith('Project')) continue;
    html += '<div class="help-category"><h4>' + esc(category) + '</h4>';
    for (const r of rows) {
      html += '<div class="help-row">' +
        '<span class="help-row-desc">' + esc(r.description) + '</span>' +
        '<span class="help-row-keys">' + _formatShortcutKeys(r.keys) + '</span>' +
        '</div>';
    }
    html += '</div>';
  }
  body.innerHTML = html;
}

act('openHelpModal', function() {
  if (helpOpen) return;
  helpOpen = true;
  _renderHelpModalBody();
  openOverlay('help-backdrop', {dismiss: closeHelpModal});
});

act('closeHelpModal', function() {
  helpOpen = false;
  closeOverlay('help-backdrop');
});

// Close help modal when clicking backdrop (not modal itself).
document.getElementById('help-backdrop').addEventListener('click', function(e) {
  if (e.target === this) closeHelpModal();
});

// Focus the unified search filter input on the current tab, or the global
// command palette as a fallback when no filter bar is visible.
function focusSearchFilter() {
  const fbar = document.getElementById('filterBar');
  const fq   = document.getElementById('filterQ');
  if (fbar && fbar.style.display !== 'none' && fq) {
    fq.focus();
    fq.select();
    return;
  }
  // Fallback: open the command palette so users can search commands.
  openCommandPalette();
}

// ── Kanban keyboard navigation state ────────────────────────────────────────
const KANBAN_COLS = ['pending','in_progress','done','failed'];
let kbKanbanIdx = -1; // index into the currently visible kanban-card list

function getKanbanCards() {
  return Array.from(document.querySelectorAll('#tab-kanban .kb-card'));
}

function kbFocusKanbanCard(idx) {
  const cards = getKanbanCards();
  if (!cards.length) { kbKanbanIdx = -1; return; }
  idx = Math.max(0, Math.min(idx, cards.length - 1));
  kbKanbanIdx = idx;
  cards.forEach((el, i) => el.classList.toggle('kb-focus', i === idx));
  cards[idx].scrollIntoView({ block: 'nearest' });
}

function kbClearKanbanFocus() {
  kbKanbanIdx = -1;
  getKanbanCards().forEach(el => el.classList.remove('kb-focus'));
}

// Move the currently focused kanban card to the previous (-1) or next (+1) column.
function kbMoveFocusedKanbanCard(direction) {
  const cards = getKanbanCards();
  if (kbKanbanIdx < 0 || kbKanbanIdx >= cards.length) return;
  const card = cards[kbKanbanIdx];
  const idStr = card.getAttribute('data-task-id');
  const id = parseInt(idStr, 10);
  if (!id) return;
  const task = appState && appState.plan && appState.plan.tasks
    ? appState.plan.tasks.find(t => t.id === id) : null;
  if (!task) return;
  // The board's column for a status: failed, skipped and timed out share one.
  const currentCol = KANBAN_COLS.includes(task.status) ? task.status : task.status ? 'failed' : 'pending';
  const ci = KANBAN_COLS.indexOf(currentCol);
  if (ci < 0) return;
  const ni = ci + direction;
  if (ni < 0 || ni >= KANBAN_COLS.length) return;
  const newStatus = KANBAN_COLS[ni];
  apiMethod('PATCH', pUrl('/api/tasks/'+id), {status: newStatus}).then(d => {
    if (d.ok) {
      toast('Task #'+id+': moved to '+newStatus.replace('_',' '), 'ok');
      refreshState();
    } else {
      toast(d.error || 'Update failed', 'err');
    }
  }).catch(() => toast('Request failed', 'err'));
}

// ── Command palette state ────────────────────────────────────────────────────
let cmdOpen = false;
let cmdSelectedIdx = 0;
let cmdFiltered = [];

function openCommandPalette() {
  cmdOpen = true;
  cmdSelectedIdx = 0;
  const inp = document.getElementById('cmd-input');
  inp.value = '';
  renderCmdResults('');
  openOverlay('cmd-backdrop', {dismiss: closeCommandPalette, focus: '#cmd-input'});
}

function closeCommandPalette() {
  cmdOpen = false;
  closeOverlay('cmd-backdrop');
}

function renderCmdResults(query) {
  const q = query.trim().toLowerCase();
  cmdFiltered = cmdList().filter(c => c.label.toLowerCase().includes(q));
  if (cmdSelectedIdx >= cmdFiltered.length) cmdSelectedIdx = 0;

  const container = document.getElementById('cmd-results');
  if (!cmdFiltered.length) {
    container.innerHTML = '<div class="cmd-no-results">No matching commands</div>';
    return;
  }
  container.innerHTML = cmdFiltered.map((c, i) => {
    const labelHtml = q
      ? esc(c.label).replace(new RegExp('('+escRe(q)+')', 'gi'), '<em>$1</em>')
      : esc(c.label);
    const sel = i === cmdSelectedIdx ? ' selected' : '';
    return '<div class="cmd-item'+sel+'" role="option" aria-selected="'+(i===cmdSelectedIdx)+'" data-idx="'+i+'" data-arg="'+i+'" data-action="cmdSelect" data-action-mouseenter="cmdHover">'+
      '<span class="cmd-item-icon">'+c.icon+'</span>'+
      '<span class="cmd-item-label cmd-item-match">'+labelHtml+'</span>'+
      (c.shortcut ? '<span class="cmd-item-shortcut"><kbd>'+esc(c.shortcut)+'</kbd></span>' : '')+
    '</div>';
  }).join('');
  scrollCmdItemIntoView();
}

function escRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function scrollCmdItemIntoView() {
  const container = document.getElementById('cmd-results');
  const sel = container.querySelector('.cmd-item.selected');
  if (sel) sel.scrollIntoView({ block: 'nearest' });
}

act('cmdSelect', function(idx) {
  const cmd = cmdFiltered[idx];
  // Still on offer: the project a command was listed for may have closed
  // under the open palette (its access withdrawn, the project removed).
  if (!cmd || !cmdList().includes(cmd)) return;
  closeCommandPalette();
  cmd.action();
}, NUM);

actOn('mouseenter', 'cmdHover', function(idx) {
  cmdSelectedIdx = idx;
  document.querySelectorAll('.cmd-item').forEach((el,i) => {
    el.classList.toggle('selected', i === idx);
    el.setAttribute('aria-selected', i === idx ? 'true' : 'false');
  });
}, NUM);

document.getElementById('cmd-input').addEventListener('input', function() {
  renderCmdResults(this.value);
});

document.getElementById('cmd-input').addEventListener('keydown', function(e) {
  if (e.key === 'ArrowDown') {
    e.preventDefault();
    cmdSelectedIdx = Math.min(cmdSelectedIdx + 1, cmdFiltered.length - 1);
    renderCmdResults(this.value);
  } else if (e.key === 'ArrowUp') {
    e.preventDefault();
    cmdSelectedIdx = Math.max(cmdSelectedIdx - 1, 0);
    renderCmdResults(this.value);
  } else if (e.key === 'Enter') {
    e.preventDefault();
    cmdSelect(cmdSelectedIdx);
  } else if (e.key === 'Escape') {
    e.preventDefault();
    closeCommandPalette();
  }
});

// Close palette when clicking backdrop (not palette itself).
document.getElementById('cmd-backdrop').addEventListener('click', function(e) {
  if (e.target === this) closeCommandPalette();
});

// ── Task keyboard navigation state ───────────────────────────────────────────
let kbTaskIdx = -1; // index into currently visible task list items

function getTaskItems() {
  return Array.from(document.querySelectorAll('#taskListFull .task-item'));
}

function kbFocusTask(idx) {
  const items = getTaskItems();
  if (!items.length) return;
  idx = Math.max(0, Math.min(idx, items.length - 1));
  kbTaskIdx = idx;
  items.forEach((el, i) => el.classList.toggle('kb-focus', i === idx));
  items[idx].scrollIntoView({ block: 'nearest' });
}

function kbClearFocus() {
  kbTaskIdx = -1;
  getTaskItems().forEach(el => el.classList.remove('kb-focus'));
}

// ── Global keyboard shortcut handler ─────────────────────────────────────────
document.addEventListener('keydown', function(e) {
  // Never intercept when typing in a real input/editable area.
  const tag = ((e.target && e.target.tagName) || '').toUpperCase();
  // An open <select> picker owns the keyboard (Task 20355). Where app.css
  // renders selects with appearance: base-select, opening one moves focus onto
  // its <option>s, so keys typed into the picker arrive here with an OPTION as
  // the target: letters and digits are its type-ahead, and Escape must close
  // the picker, not the dialog behind it (dismissTopOverlay below would).
  if (tag === 'OPTION') return;
  const inInput = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || e.target.isContentEditable;

  // Cmd/Ctrl+K — open command palette (always, even in inputs).
  if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
    e.preventDefault();
    if (cmdOpen) { closeCommandPalette(); } else { openCommandPalette(); }
    return;
  }

  // Escape — close whichever dialog is in front.
  //
  // This used to be a hand-written chain testing one overlay at a time, which
  // had three problems the overlay stack removes outright. It covered 6 of the
  // 25 dialogs, so Escape did nothing in the other 19. It hard-coded the
  // stacking order — the sandbox terminal above the task details modal
  // (Task 20265) — which the stack now knows for free, since the last dialog
  // opened is by definition the one in front. And its last branch,
  // `document.querySelector('.voice-modal-backdrop').remove()`, deleted a
  // *static* node: the voice modal is only ever hidden, never created, so the
  // selector matched whether or not it was open and the first Escape anywhere
  // on the page destroyed it for the life of the document, after which
  // openVoiceModal() threw on a null.
  //
  // dismissTopOverlay() runs the dialog's own close function — the same one its
  // backdrop click and its Close button call — so focus restoration cannot be
  // skipped by leaving through this path.
  if (e.key === 'Escape') {
    if (dismissTopOverlay()) return;
    kbClearFocus();
    kbClearKanbanFocus();
    return;
  }

  // All remaining shortcuts are blocked when typing in inputs.
  if (inInput) return;
  // Also block when palette / help modal is open.
  if (cmdOpen || helpOpen) return;

  // ?: open keyboard shortcuts help modal (works without modifier — shift+/ produces this key).
  if (e.key === '?' && !e.metaKey && !e.ctrlKey && !e.altKey) {
    e.preventDefault();
    openHelpModal();
    return;
  }

  // /: focus the search filter bar (or open command palette as fallback).
  if (e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey) {
    e.preventDefault();
    focusSearchFilter();
    return;
  }

  // 1-9: switch to tab by number.
  if (e.key >= '1' && e.key <= '9' && !e.metaKey && !e.ctrlKey && !e.altKey) {
    const idx = parseInt(e.key, 10) - 1;
    if (TAB_KEYS[idx]) { switchTab(TAB_KEYS[idx]); kbClearFocus(); kbClearKanbanFocus(); }
    return;
  }

  // r: refresh the open project's state, or with none open the project list.
  if (e.key === 'r' && !e.metaKey && !e.ctrlKey && !e.altKey) {
    refreshState();
    return;
  }

  // t: toggle dark/light theme.
  if (e.key === 't' && !e.metaKey && !e.ctrlKey && !e.altKey) {
    toggleTheme();
    return;
  }

  // n: new task — switch to Tasks tab and focus the add-task input.
  if (e.key === 'n' && !e.metaKey && !e.ctrlKey && !e.altKey) {
    switchTab('tasks');
    kbClearFocus();
    // Refused with no project open, and then there is no form to type into.
    setTimeout(() => { const el = document.getElementById('newTaskTitle'); if (el && activeTab === 'tasks') el.focus(); }, 100);
    return;
  }

  // j/k: move focus through task or kanban-card list (depending on active tab).
  if ((e.key === 'j' || e.key === 'k') && !e.metaKey && !e.ctrlKey && !e.altKey) {
    if (activeTab === 'tasks') {
      e.preventDefault();
      const items = getTaskItems();
      if (!items.length) return;
      if (kbTaskIdx < 0) {
        kbFocusTask(e.key === 'j' ? 0 : items.length - 1);
      } else {
        kbFocusTask(kbTaskIdx + (e.key === 'j' ? 1 : -1));
      }
      return;
    }
    if (activeTab === 'kanban') {
      e.preventDefault();
      const cards = getKanbanCards();
      if (!cards.length) return;
      if (kbKanbanIdx < 0) {
        kbFocusKanbanCard(e.key === 'j' ? 0 : cards.length - 1);
      } else {
        kbFocusKanbanCard(kbKanbanIdx + (e.key === 'j' ? 1 : -1));
      }
      return;
    }
  }

  // h/l: move focused kanban card to previous (h) or next (l) column.
  if ((e.key === 'h' || e.key === 'l') && activeTab === 'kanban' && !e.metaKey && !e.ctrlKey && !e.altKey) {
    e.preventDefault();
    if (kbKanbanIdx < 0) {
      const cards = getKanbanCards();
      if (cards.length) kbFocusKanbanCard(0);
      return;
    }
    kbMoveFocusedKanbanCard(e.key === 'l' ? 1 : -1);
    return;
  }

  // Enter: open edit modal for the focused task.
  if (e.key === 'Enter' && activeTab === 'tasks' && kbTaskIdx >= 0) {
    e.preventDefault();
    const items = getTaskItems();
    const item = items[kbTaskIdx];
    if (item) {
      const editBtn = item.querySelector('.act.edit');
      if (editBtn) editBtn.click();
    }
    return;
  }
}, true); // use capture so we run before chat voice handler

// ── Init ─────────────────────────────────────────────────────────────────────

// On page load, probe the server. If it returns 401 show the login modal,
// otherwise detect multi-project mode and start WebSocket (SSE as fallback).
// First paint. /api/projects is both the authentication probe and the landing
// page's data, which is the whole point of doing it in that order.
//
// This used to probe with /api/state and then request /api/projects from inside
// its .then(), which cost the landing page twice over. /api/state is scoped to
// the hub's own WorkDir when no project is selected, so the probe downloaded
// that project's entire task list — 734 KB for cloop, its largest — and in
// multi-project mode the body was then discarded unread, because the
// r.json() branch below only runs for a single project. The projects list, the
// one thing the user is waiting to see, could not start loading until that
// discarded download had finished.
//
// Both endpoints carry the same Perm: read, so /api/projects 401s under exactly
// the conditions /api/state did and the probe is no weaker for the swap
// (Task 20280).
//
// The list also decides what the page is: with one project the hub's own is
// in view unasked, with several none is until one is opened. So nothing
// per-project is shown before it answers, and an answer that is not a list is
// asked for again rather than read as "one project" (Task 20508).
// bootWait is how long to wait before asking again; it doubles, to 30 s.
let bootWait = 1000;
function checkAuthAndInit() {
  let listed = false;
  fetch('/api/projects', {headers: authHeaders()}).then(pr => {
    if (pr.status === 401) {
      handleUnauthorized(pr);
      return;
    }
    return pr.json().then(pd => {
      // An error body (a 429, a 5xx) parses, and is not a list.
      if (!pd || !Array.isArray(pd.projects)) throw new Error('not a project list');
      listed = true;
      bootWait = 1000;
      const projects = pd.projects;
      isMultiProject = pd.multi_project === true || projects.length > 1;
      rosterKnown = true;
      connectWS();
      if (isMultiProject) {
        // In multi-project mode, Projects list is the landing page. No
        // per-project state is fetched here: opening a project reconnects the
        // WebSocket scoped to it and the connect burst delivers that state.
        //
        // Handed to switchTab rather than rendered here, because switching to
        // the Projects tab calls loadProjects() itself — rendering first would
        // draw the roster and then immediately re-request it.
        seedProjects(pd);
        switchTab('projects');
        // Back from a sign-in the dashboard sent the user through: reopen
        // the project and tab they were on (32-renew.js).
        resumeView(projects);
        return;
      }
      // The hub's one project is in view from here on: offer its tabs.
      onlyProjectPath = projects[0] ? projects[0].path : '';
      syncNav();
      // Single-project mode renders the Overview immediately, so this is the
      // one path that still needs the state document up front.
      return fetch('/api/state', {headers: authHeaders()})
        .then(r => r.json()).then(s => render(s)).catch(() => {})
        .then(() => {
          // Still show the "Project" scope hint for the default Overview tab.
          updateScopeHint(activeTab || 'overview');
          resumeView(projects);
          // Overview is the landing tab here, so its Executor card needs its
          // one non-state-diff field (Task 20160), and its Members card its
          // roster (Task 20366).
          loadExecutors();
          loadProjectMembers();
        });
    });
    // Initial run state arrives as a 'run_state' WebSocket event on connect
    // (see handleWS), and subsequent transitions are pushed by the watcher
    // and the run/stop handlers — no polling required.
  }).catch(() => {
    // Something after the list threw: connect anyway, so pushes still arrive.
    if (listed) return connectWS();
    // The list could not be read: the hub is restarting, the network dropped,
    // or it answered with an error. Ask again. The page used to connect its
    // stream regardless, which with no list read is the hub's own project's:
    // a hub of several then showed that one, tabs and all, until a reload.
    if (bootWait === 1000) toast('Could not load the project list. Trying again…', 'err');
    setTimeout(checkAuthAndInit, bootWait);
    bootWait = Math.min(bootWait * 2, 30000);
  });
}

// ── Theme toggle ─────────────────────────────────────────────────────────────

function _applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  const icon = document.getElementById('themeToggleIcon');
  if (icon) {
    // Sun = currently dark (click to go light), Moon = currently light (click to go dark).
    icon.textContent = theme === 'light' ? '\u263D' : '\u2600';
  }
  const btn = document.getElementById('themeToggleBtn');
  if (btn) btn.setAttribute('aria-label', theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode');
}

// Sync icon with whatever the FOUC script already set.
(function() {
  const t = document.documentElement.getAttribute('data-theme') || 'dark';
  _applyTheme(t);
})();

act('toggleTheme', function() {
  const current = document.documentElement.getAttribute('data-theme') || 'dark';
  const next = current === 'light' ? 'dark' : 'light';
  localStorage.setItem('cloop-theme', next);
  _applyTheme(next);
  // Redraw the timeline if it's the active tab so SVG colors update. Loaded,
  // not re-rendered: renderTimeline takes the response it draws, and called
  // bare it threw on every theme toggle made on this tab (Task 20407).
  if (typeof activeTab !== 'undefined' && activeTab === 'timeline') {
    loadTimeline();
  }
});

checkAuthAndInit();

