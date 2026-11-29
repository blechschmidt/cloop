// deeplink_scenarios.js — the dashboard's addresses, driven through the real
// bundle (Tasks 20417, 20534).
//
// The address bar names the view on screen: /?project=<path>&tab=<name>
// &task=<id>, each part left out when it is the default. A link opens what it
// names; moving around writes the address, one history entry per press; Back
// and Forward step between views; a task's details are an entry of their own
// that closing them undoes. testdata/domshim.js models the session history
// and records every call into __harness.history.
//
// Run by TestDashboard_Addresses. Each scenario returns a plain object; the Go
// side asserts on it. Printed as one JSON document.
//
// Usage: node deeplink_scenarios.js <domshim.js> <bundle.js>

'use strict';

const shimPath = process.argv[2];
const bundlePath = process.argv[3];

// Three projects whose task IDs do not overlap.
function state(name, base) {
  return {
    goal: name + ' goal', status: 'idle', workdir: '/srv/' + name,
    plan: {goal: name + ' goal', tasks: [
      {id: base + 1, title: name + ' one', status: 'pending', priority: 1},
      {id: base + 2, title: name + ' two', status: 'pending', priority: 2},
    ]},
  };
}
const STATES = {0: state('alpha', 100), 1: state('beta', 200), 2: state('gamma', 300)};

function roster(names) {
  return {
    multi_project: names.length > 1, stats: {total_projects: names.length},
    projects: names.map(n => ({name: n, path: '/srv/' + n, goal: n + ' goal', total_tasks: 2, done_tasks: 0, health: 'idle'})),
  };
}

const clone = o => JSON.parse(JSON.stringify(o));
const settle = n => globalThis.__settle(n || 5);

// The tabs switchTab accepted, in order (it names each to the telemetry
// reporter; the shim has no selectors to read the active panel back).
let views;

// boot loads a fresh shim and bundle at the address search names.
async function boot(search, names) {
  for (const k of Object.keys(require.cache)) delete require.cache[k];
  require(shimPath);
  const h = globalThis.__harness;
  h.projects = roster(names || ['alpha', 'beta', 'gamma']);
  h.states = clone(STATES);
  views = [];
  globalThis.cloopTelemetry = {setView: v => views.push(v), setRelease() {}};
  location.search = search || '';
  require(bundlePath);
  document.dispatchEvent({type: 'DOMContentLoaded', target: document});
  await settle(8);
  const ws = h.sockets[h.sockets.length - 1];
  if (ws) ws.open();
  await settle(3);
  return h;
}

// deliver hands the newest stream its project's first frame.
async function deliver(h, idx) {
  const ws = h.sockets[h.sockets.length - 1];
  ws.open();
  ws.deliver('task_update', clone(STATES[idx]));
  await settle();
}

// What is on screen, and what the address says.
function view(h) {
  const ws = h.sockets[h.sockets.length - 1];
  return {
    tab: views.length ? views[views.length - 1] : 'overview',
    project: String(document.getElementById('projSelectorLabel').textContent || ''),
    in_project: document.body.classList.contains('in-project'),
    // The shim parses no markup, so a dialog's data-overlay is unset and
    // openOverlay shows it with display: flex.
    details: document.getElementById('td-overlay').style.display === 'flex',
    address: location.pathname + location.search,
    entries: history.length,
    socket: ws ? ws.url : '',
  };
}

const shown = id => document.getElementById(id).style.display === 'flex';
// The history calls since mark, as "op url".
const ops = (h, mark) => h.history.slice(mark || 0).map(e => e.op + ' ' + e.url);
const toastText = () => String(document.getElementById('toast').textContent || '');
// A press: fn runs in one turn, as a click handler does, then the page settles.
async function press(fn) {
  fn();
  await settle();
}
// Back and Forward, as the browser's buttons: the traversal and its popstate
// come a task later.
async function back() { history.back(); await settle(8); }
async function forward() { history.forward(); await settle(8); }

const scenarios = {
  // A link to a project, its path's slashes spelled %2F as `cloop remote
  // init` prints them: the project opens on its Overview, and the address is
  // written once, in place, with the slashes readable.
  async project_link() {
    const h = await boot('?project=' + encodeURIComponent('/srv/beta'));
    return Object.assign(view(h), {ops: ops(h)});
  },

  // A link to a project's tab: opened there, and the address left as it is.
  async project_tab_link() {
    const h = await boot('?project=/srv/beta&tab=tasks');
    await deliver(h, 1);
    return Object.assign(view(h), {ops: ops(h), rendered: globalThis.__renderedTaskIds()});
  },

  // A link to a task: its project, its tab, and its details, read from the
  // project the link names.
  async task_link() {
    const h = await boot('?project=/srv/beta&tab=tasks&task=202');
    await deliver(h, 1);
    return Object.assign(view(h), {ops: ops(h), asked: h.requests.map(r => r.url).filter(u => u.includes('/details'))});
  },

  // A link to a project the list does not hold: nothing opens, the page says
  // so, and the address becomes the list's.
  async unknown_project() {
    const h = await boot('?project=/srv/nope&tab=tasks');
    return Object.assign(view(h), {ops: ops(h), toast: toastText()});
  },

  // No link: the list, and nothing written.
  async no_link() {
    const h = await boot('');
    return Object.assign(view(h), {ops: ops(h)});
  },

  // Moving around writes the address, one entry per press; Back and Forward
  // walk the same views back and forth and write nothing.
  async navigation() {
    const h = await boot('');
    const out = {steps: []};
    const step = async (name, fn) => {
      const mark = h.history.length;
      await fn();
      out.steps.push(Object.assign({name, ops: ops(h, mark)}, view(h)));
    };
    await step('open beta', async () => { await press(() => window.openProject(1, 'beta')); await deliver(h, 1); });
    await step('tasks', () => press(() => window.switchTab('tasks')));
    await step('settings', () => press(() => window.switchTab('settings')));
    await step('back to the list', () => press(() => window.clearProjectSelection()));
    await step('executors', () => press(() => window.switchTab('executors')));
    await step('open gamma', async () => { await press(() => window.openProject(2, 'gamma')); await deliver(h, 2); });
    await step('back 1', back);
    await step('back 2', back);
    await step('back 3', async () => { await back(); await deliver(h, 1); });
    await step('back 4', back);
    await step('back 5', back);
    await step('forward 1', forward);
    await step('forward 2', forward);
    return out;
  },

  // A press that opens a project, its Tasks and a task — the Executors tab's
  // task links do — is one entry. Closing the details then leaves the
  // project's Tasks on screen, in place of that entry.
  async one_entry_per_press() {
    const h = await boot('?tab=executors');
    const mark = h.history.length;
    await press(() => { window.openProject(1, 'beta'); window.switchTab('tasks'); window.openTaskDetails(201); });
    const opened = Object.assign(view(h), {ops: ops(h, mark)});
    const mark2 = h.history.length;
    await press(() => window.closeTaskDetails());
    return {opened, closed: Object.assign(view(h), {ops: ops(h, mark2)})};
  },

  // A task's details are an entry of their own. Closing them goes back over
  // it rather than adding another; Back closes them; Forward opens them again.
  async task_details() {
    const h = await boot('?project=/srv/beta&tab=tasks');
    await deliver(h, 1);
    const out = {};
    let mark = h.history.length;
    await press(() => window.openTaskDetails(201));
    out.opened = Object.assign(view(h), {ops: ops(h, mark)});
    mark = h.history.length;
    await press(() => window.closeTaskDetails());
    await settle(8);
    out.closed = Object.assign(view(h), {ops: ops(h, mark)});
    mark = h.history.length;
    await press(() => window.openTaskDetails(202));
    await back();
    out.back = Object.assign(view(h), {ops: ops(h, mark)});
    mark = h.requests.length;
    await forward();
    out.forward = Object.assign(view(h), {asked: h.requests.slice(mark).map(r => r.url).filter(u => u.includes('/details'))});
    return out;
  },

  // Closing a task's details and opening another's in one turn: the Back the
  // closing makes lands after the opening, and the address must still name
  // what is on screen when it has.
  async close_then_open_at_once() {
    const h = await boot('?project=/srv/beta&tab=tasks');
    await deliver(h, 1);
    await press(() => window.openTaskDetails(201));
    await press(() => { window.closeTaskDetails(); window.openTaskDetails(202); });
    await settle(8);
    return view(h);
  },

  // "Edit task" from a task's details: the details close by going back, and
  // the edit dialog they opened stays — the Back was the page's own.
  async edit_from_details() {
    const h = await boot('?project=/srv/beta&tab=tasks');
    await deliver(h, 1);
    await press(() => window.openTaskDetails(201));
    await press(() => window.taskDetailsEditCurrent());
    await settle(8);
    return Object.assign(view(h), {edit_open: shown('modal-overlay')});
  },

  // Back with a dialog open: the dialog belonged to the view Back left.
  async back_closes_dialogs() {
    const h = await boot('');
    await press(() => window.openProject(1, 'beta'));
    await deliver(h, 1);
    await press(() => window.switchTab('tasks'));
    await press(() => window.openEditModal(201));
    const before = shown('modal-overlay');
    await back();
    return Object.assign(view(h), {before, edit_open: shown('modal-overlay')});
  },

  // The open project leaves the list under the page: back to the list, in
  // place of the entry that showed it — Back must not lead to it again.
  async project_gone() {
    const h = await boot('');
    await press(() => window.openProject(1, 'beta'));
    await deliver(h, 1);
    const mark = h.history.length;
    const ws = h.sockets[h.sockets.length - 1];
    h.projects = roster(['alpha', 'gamma']);
    ws.deliver('projects', clone(h.projects));
    await settle(8);
    return Object.assign(view(h), {ops: ops(h, mark)});
  },

  // A hub with one project has it in view unnamed: its tabs have addresses of
  // their own, and a link that names the project opens it all the same.
  async one_project() {
    let h = await boot('', ['alpha']);
    const out = {landing: Object.assign(view(h), {ops: ops(h)})};
    await press(() => window.switchTab('tasks'));
    out.tasks = Object.assign(view(h), {ops: ops(h)});
    h = await boot('?tab=tasks', ['alpha']);
    out.tab_link = Object.assign(view(h), {ops: ops(h)});
    h = await boot('?project=/srv/alpha&tab=tasks', ['alpha']);
    out.project_link = Object.assign(view(h), {ops: ops(h)});
    // A link to another project's task: not the only project's task #101.
    h = await boot('?project=/srv/other&tab=tasks&task=101', ['alpha']);
    out.other_project = Object.assign(view(h), {ops: ops(h), toast: toastText()});
    return out;
  },

  // On a hub of one project the page is usable while its state loads. A tab
  // pressed then, with the project opened or not, stays when boot ends: the
  // address names nothing, so boot opens nothing over it.
  async press_during_boot() {
    const out = {};
    for (const how of ['tab', 'project']) {
      for (const k of Object.keys(require.cache)) delete require.cache[k];
      require(shimPath);
      const h = globalThis.__harness;
      h.projects = roster(['alpha']);
      h.states = clone(STATES);
      views = [];
      globalThis.cloopTelemetry = {setView: v => views.push(v), setRelease() {}};
      location.search = '';
      // The state boot reads on such a hub is held until the press is made.
      const real = globalThis.fetch;
      let release = null;
      globalThis.fetch = function(url, o) {
        if (!release && String(url).startsWith('/api/state')) {
          return new Promise(r => { release = () => r(real(url, o)); });
        }
        return real(url, o);
      };
      require(bundlePath);
      document.dispatchEvent({type: 'DOMContentLoaded', target: document});
      await settle(8);
      if (!release) { out[how] = {error: 'boot never asked for the state'}; continue; }
      if (how === 'project') window.openProject(0, 'alpha');
      window.switchTab('tasks');
      await settle();
      release();
      await settle(8);
      out[how] = Object.assign(view(h), {ops: ops(h)});
    }
    return out;
  },

  // A sign-in the session needs takes the view along: the address it comes
  // back to is the one on screen.
  async sign_in_keeps_the_view() {
    const h = await boot('?project=/srv/beta&tab=tasks');
    await deliver(h, 1);
    let went = '';
    location.assign = u => { went = String(u); };
    window.signInAgain(true);
    return {went, address: view(h).address};
  },
};

(async () => {
  const out = {};
  for (const [name, fn] of Object.entries(scenarios)) {
    try {
      out[name] = await fn();
    } catch (e) {
      out[name] = {error: String(e && e.stack || e)};
    }
  }
  process.stdout.write(JSON.stringify(out));
})();
