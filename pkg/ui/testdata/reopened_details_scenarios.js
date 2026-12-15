// reopened_details_scenarios.js — opens the task details of tasks whose
// recorded summary is a provider refusal, against the real dashboard bundle
// (Task 20555).
//
// A task still filed as done on a refusal is an open finding and is offered the
// two verdicts. One the ledger sweep or the hub's merge reopened is pending and
// queued again: its details say so instead of asking for a reopen it already
// had. Run by TestDashboard_ReopenedTaskDetailsSayItIsQueued; each scenario
// returns {html, error}, printed as one JSON document on stdout.
//
// Usage: node reopened_details_scenarios.js <domshim.js> <bundle.js>

'use strict';

const shimPath = process.argv[2];
const bundlePath = process.argv[3];

const FABLE = "You've reached your Fable limit. Switch to another model to continue.";
const RECORD = {
  class: 'model_limit',
  reason: 'Fable limit reached',
  evidence: FABLE,
  summary_fingerprint: 'f00d',
};
// Reopened by the hub when a run on an executor recorded it done.
const REOPENED = {id: 8, title: 'Add the parser', status: 'pending', priority: 4, result: FABLE, abort: RECORD};
// Still filed as done on the refusal: an open finding.
const OPEN = {id: 9, title: 'Document the flags', status: 'done', priority: 5, result: FABLE, abort: RECORD};

const PROJECT = {
  goal: 'g', status: 'paused',
  plan: {goal: 'g', tasks: [REOPENED, OPEN]},
};

function clone(o) { return JSON.parse(JSON.stringify(o)); }

async function boot() {
  for (const k of Object.keys(require.cache)) delete require.cache[k];
  require(shimPath);
  const h = globalThis.__harness;
  h.states = {0: clone(PROJECT)};
  h.projects = {multi_project: false, stats: {total_projects: 1}, projects: []};
  h.routes['/api/tasks/8/details'] = {ok: true, task: clone(REOPENED)};
  h.routes['/api/tasks/9/details'] = {ok: true, task: clone(OPEN)};
  require(bundlePath);
  await globalThis.__settle(5);
  const ws = h.sockets[h.sockets.length - 1];
  if (ws) ws.open();
  await globalThis.__settle(3);
  return h;
}

async function details(id) {
  await boot();
  window.openTaskDetails(id);
  await globalThis.__settle(6);
  return {html: document.getElementById('td-body').innerHTML || ''};
}

const scenarios = {
  reopened: () => details(8),
  open: () => details(9),
};

(async () => {
  const out = {};
  for (const [name, fn] of Object.entries(scenarios)) {
    try {
      out[name] = await fn();
    } catch (e) {
      out[name] = {html: '', error: String((e && e.stack) || e)};
    }
  }
  process.stdout.write(JSON.stringify(out));
})();
