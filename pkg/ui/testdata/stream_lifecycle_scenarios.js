// stream_lifecycle_scenarios.js — the dashboard's realtime stream lifecycle,
// driven against the real bundle (Task 51).
//
//   "Completed tasks of some projects do not show in the cloop UI when
//    selecting 'Show completed'."
//
// Two defects behind that, both about *when* a stream exists rather than about
// any string in the source, which is why they are driven here rather than
// grepped:
//
//   1. A project switch leaked the stream it was switching away from.
//      connectWS() closed the socket in wsConn and installed the new one in
//      its place, but the old socket's onclose — which fires after the
//      handshake, i.e. after the successor is already in wsConn — cleared the
//      slot unconditionally. The next switch therefore found nothing to close
//      and left a live, project-scoped subscription behind, once per switch,
//      until the hub's per-IP WebSocket cap (8) refused the page any further
//      streams and a project opened after that had no stream of its own.
//
//   2. A state_diff that arrived while the page held no state was merged into
//      an empty object, so the plan became the few tasks the delta mentioned
//      and everything it did not mention — the project's whole completed
//      history — was absent. Nothing restored it: the opening task_update is
//      the only full state a stream carries, and Task 20134 removed the
//      per-switch /api/state refetch.
//
// Run by TestDashboard_StreamLifecycle. Each scenario returns a flat object
// and the Go side asserts on it. Printed as one JSON document on stdout.
//
// Usage: node stream_lifecycle_scenarios.js <domshim.js> <bundle.js>

'use strict';

const shimPath = process.argv[2];
const bundlePath = process.argv[3];

// Task IDs are partitioned by project, as in scoping_scenarios.js, so a row
// from the wrong project is unambiguous. Each project has completed tasks and
// one that is not completed: "the completed ones are missing" is only a
// falsifiable claim about a plan that has both.
const ALPHA = {
  goal: 'alpha goal',
  status: 'running',
  plan: {goal: 'alpha goal', tasks: [
    {id: 101, title: 'alpha one',   status: 'done',        priority: 1, completed_at: '2026-12-01T10:00:00Z'},
    {id: 102, title: 'alpha two',   status: 'done',        priority: 2, completed_at: '2026-12-01T11:00:00Z'},
    {id: 103, title: 'alpha three', status: 'in_progress', priority: 3},
  ]},
};
const BETA = {
  goal: 'beta goal',
  status: 'running',
  plan: {goal: 'beta goal', tasks: [
    {id: 201, title: 'beta one',   status: 'done',        priority: 1, completed_at: '2026-12-02T10:00:00Z'},
    {id: 202, title: 'beta two',   status: 'done',        priority: 2, completed_at: '2026-12-02T11:00:00Z'},
    {id: 203, title: 'beta three', status: 'done',        priority: 3, completed_at: '2026-12-02T12:00:00Z'},
    {id: 204, title: 'beta four',  status: 'in_progress', priority: 4},
  ]},
};

const PROJECTS = {
  multi_project: true,
  stats: {total_projects: 2},
  projects: [
    {name: 'alpha', path: '/srv/alpha', goal: 'alpha goal', total_tasks: 3, done_tasks: 2, health: 'running'},
    {name: 'beta',  path: '/srv/beta',  goal: 'beta goal',  total_tasks: 4, done_tasks: 3, health: 'running'},
  ],
};

function clone(o) { return JSON.parse(JSON.stringify(o)); }

// boot gives each scenario its own module registry, so bundle-level state
// (appState, selectedProjectIdx, the socket list) never leaks between them.
async function boot() {
  for (const k of Object.keys(require.cache)) delete require.cache[k];
  require(shimPath);
  const h = globalThis.__harness;
  h.states = {0: clone(ALPHA), 1: clone(BETA)};
  h.projects = clone(PROJECTS);

  require(bundlePath);
  await globalThis.__settle(5);
  const ws0 = h.sockets[h.sockets.length - 1];
  if (ws0) ws0.open();
  await globalThis.__settle(2);
  return h;
}

function currentSocket(h) { return h.sockets[h.sockets.length - 1]; }

// live counts the sockets a browser would still have connected: CONNECTING or
// OPEN. A socket in CLOSING has had close() called on it and will go away on
// its own; one the bundle never closed will not.
function live(h) {
  return h.sockets.filter(s => s.readyState === 0 || s.readyState === 1);
}

function liveURLs(h) {
  return live(h).map(s => s.url.replace(/^.*\/api\/ws/, '').replace(/token=[^&]*&?/, ''));
}

// finishClose completes the closing handshake on every socket the bundle has
// asked to close, which is what a browser does a moment later. This is the
// step the leak needed: the late onclose is the one that used to disown the
// socket that had just replaced it.
function settleCloses(h) {
  for (const s of h.sockets) {
    if (s.readyState === 2) s.finishClose();
  }
}

// openTasks walks to a project's Tasks tab with its completed tasks revealed,
// the view the report is about.
async function openTasksWithCompleted(h, idx, name, state) {
  window.openProject(idx, name);
  await globalThis.__settle();
  const ws = currentSocket(h);
  ws.open();
  if (state) ws.deliver('task_update', clone(state));
  window.switchTab('tasks');
  await globalThis.__settle(2);
  if (!showingCompleted()) {
    window.toggleCompletedTasks();
    await globalThis.__settle(2);
  }
  return ws;
}

function showingCompleted() {
  const btn = document.getElementById('toggleCompletedBtn');
  return !!btn && String(btn.textContent).indexOf('Hide') === 0;
}

function toggleLabel() {
  const btn = document.getElementById('toggleCompletedBtn');
  return btn ? String(btn.textContent) : '';
}

function stateReads(h) {
  return h.requests.filter(r => r.url.indexOf('/api/state') === 0).map(r => r.url);
}

const scenarios = {
  // The leak itself, in the navigation that produces it: a project, back to
  // the landing page, a project again. Each step's closing handshake is
  // completed on the way, as a browser completes it.
  async switching_leaves_one_stream() {
    const h = await boot();

    await openTasksWithCompleted(h, 0, 'alpha', ALPHA);
    settleCloses(h);
    await globalThis.__settle(2);

    window.clearProjectSelection();
    await globalThis.__settle();
    currentSocket(h).open();
    settleCloses(h);
    await globalThis.__settle(2);

    await openTasksWithCompleted(h, 1, 'beta', BETA);
    settleCloses(h);
    await globalThis.__settle(2);

    window.clearProjectSelection();
    await globalThis.__settle();
    currentSocket(h).open();
    settleCloses(h);
    await globalThis.__settle(2);

    await openTasksWithCompleted(h, 0, 'alpha', ALPHA);
    settleCloses(h);
    await globalThis.__settle(2);

    return {
      opened: h.sockets.length,
      live: live(h).length,
      liveURLs: liveURLs(h),
      rendered: globalThis.__renderedTaskIds(),
    };
  },

  // Eight switches, the hub's per-IP cap. The count is the point: one stream
  // per page however long the user browses, because the ninth is where the hub
  // starts refusing and a project opened after that had no stream at all.
  async many_switches_still_one_stream() {
    const h = await boot();

    for (let i = 0; i < 8; i++) {
      const even = i % 2 === 0;
      await openTasksWithCompleted(h, even ? 0 : 1, even ? 'alpha' : 'beta', even ? ALPHA : BETA);
      settleCloses(h);
      await globalThis.__settle(2);
    }

    return {
      opened: h.sockets.length,
      live: live(h).length,
      liveURLs: liveURLs(h),
      rendered: globalThis.__renderedTaskIds(),
    };
  },

  // The second defect: a delta lands while the page holds no state, because
  // the stream that would have brought the baseline never did. The plan must
  // not become the delta.
  async delta_without_state_does_not_become_the_plan() {
    const h = await boot();

    // Beta's Tasks tab, completed revealed, so the toggle is already on and
    // the only question is what the list holds.
    await openTasksWithCompleted(h, 1, 'beta', BETA);

    // Leave and come back, and this time the stream brings no opening frame —
    // the hub withheld it (a state read that failed) or refused the stream.
    window.clearProjectSelection();
    await globalThis.__settle();
    currentSocket(h).open();
    settleCloses(h);
    await globalThis.__settle(2);

    window.openProject(1, 'beta');
    await globalThis.__settle();
    const ws = currentSocket(h);
    ws.open();
    window.switchTab('tasks');
    await globalThis.__settle(2);
    const beforeDelta = globalThis.__renderedTaskIds();

    // A project under a live run pushes deltas every second or so; this is one
    // of them, naming only what changed.
    ws.deliver('state_diff', {tasks_changed: [{id: 204, status: 'in_progress'}]});
    await globalThis.__settle(2);
    const rightAfterDelta = globalThis.__renderedTaskIds();

    // And the read the client makes to fill the hole it was handed.
    await globalThis.__settle(6);

    return {
      beforeDelta,
      rightAfterDelta,
      rendered: globalThis.__renderedTaskIds(),
      stateReads: stateReads(h),
      showingCompleted: showingCompleted(),
    };
  },

  // The press itself: "Show completed" clicked before any state has arrived
  // used to move the label and nothing else. It must ask for what it needs.
  async show_completed_before_any_state() {
    const h = await boot();

    window.openProject(1, 'beta');
    await globalThis.__settle();
    currentSocket(h).open();
    window.switchTab('tasks');
    await globalThis.__settle(2);

    const readsBefore = stateReads(h).length;
    window.toggleCompletedTasks();
    await globalThis.__settle(6);

    return {
      label: toggleLabel(),
      readsByThePress: stateReads(h).length - readsBefore,
      rendered: globalThis.__renderedTaskIds(),
    };
  },

  // A delta the page *can* apply still applies: the guard must not cost the
  // live stream its updates.
  async delta_with_state_still_merges() {
    const h = await boot();

    const ws = await openTasksWithCompleted(h, 1, 'beta', BETA);
    ws.deliver('state_diff', {
      tasks_added: [{id: 205, title: 'beta five', status: 'done', priority: 5, completed_at: '2026-12-02T13:00:00Z'}],
    });
    await globalThis.__settle(2);

    return {
      rendered: globalThis.__renderedTaskIds(),
      stateReads: stateReads(h),
    };
  },

  // And a switch must still leave the live stream connected and rendering:
  // the straggler-closing must not take the socket the page is now using, and
  // the stale socket's late close must not report the live stream as lost.
  async live_stream_survives_the_switch() {
    const h = await boot();

    await openTasksWithCompleted(h, 0, 'alpha', ALPHA);
    const ws = await openTasksWithCompleted(h, 1, 'beta', BETA);
    settleCloses(h);
    await globalThis.__settle(2);

    ws.deliver('state_diff', {tasks_changed: [{id: 204, status: 'done', completed_at: '2026-12-02T14:00:00Z'}]});
    await globalThis.__settle(2);

    const dot = document.getElementById('liveDot');
    return {
      rendered: globalThis.__renderedTaskIds(),
      live: live(h).length,
      connected: !!(dot && dot.classList.contains('connected')),
      stateReads: stateReads(h),
    };
  },
};

(async () => {
  const out = {};
  for (const [name, fn] of Object.entries(scenarios)) {
    try {
      out[name] = await fn();
    } catch (e) {
      out[name] = {error: String((e && e.stack) || e)};
    }
  }
  process.stdout.write(JSON.stringify(out));
})().then(() => process.exit(0), e => {
  process.stderr.write(String((e && e.stack) || e));
  process.exit(2);
});
