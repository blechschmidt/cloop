// livelog_scenarios.js — what the dashboard shows of a run's output as its
// stream opens, goes on and opens again (Task 20559), against the real bundle.
//
// Run by TestDashboard_LiveOutputIsReplayedOnce, which judges what it prints:
// one JSON document on stdout.
//
// Usage: node livelog_scenarios.js <domshim.js> <bundle.js>

'use strict';

const shimPath = process.argv[2];
const bundlePath = process.argv[3];

const PROJECT = {goal: 'ship it', status: 'running', plan: {goal: 'ship it', tasks: [{id: 1, title: 'one', status: 'in_progress', priority: 1}]}};
const PROJECTS = {
  multi_project: true,
  stats: {total_projects: 1},
  projects: [{name: 'alpha', path: '/srv/alpha', goal: 'ship it', total_tasks: 1, done_tasks: 0, health: 'running'}],
};

const shown = () => document.getElementById('liveOutputBox').textContent;

async function main() {
  require(shimPath);
  const h = globalThis.__harness;
  h.states = {0: PROJECT};
  h.projects = PROJECTS;
  // The hub answers this at once, which used to be the case that went wrong.
  h.routes['/api/livelog'] = {running: true, lines: ['one\n', 'two\n']};
  require(bundlePath);
  await globalThis.__settle(5);
  window.openProject(0, 'alpha');
  await globalThis.__settle();
  const out = {};
  const socket = () => h.sockets[h.sockets.length - 1];

  let ws = socket();
  ws.open();
  await globalThis.__settle(4);
  ws.deliver('task_update', PROJECT);
  ws.deliver('step_output', {chunk: 'one\ntwo\n', replay: true});
  out.opened = shown();
  ws.deliver('step_output', {chunk: 'thr'});
  ws.deliver('step_output', {chunk: 'ee\n'});
  out.went_on = shown();

  // The connection drops, two lines are missed, and it comes back.
  const before = h.sockets.length;
  ws.finishClose();
  for (let i = 0; i < 200 && h.sockets.length === before; i++) await new Promise(r => setTimeout(r, 50)); // the page backs off first
  out.reconnected = h.sockets.length > before;
  ws = socket();
  ws.open();
  await globalThis.__settle(4);
  ws.deliver('step_output', {chunk: 'one\ntwo\nthree\nfour\nfive\n', replay: true});
  out.came_back = shown();
  out.asked = h.requests.filter(r => r.url.startsWith('/api/livelog')).length;
  return out;
}

main().then(o => { process.stdout.write(JSON.stringify(o)); process.exit(0); },
  e => { process.stdout.write(JSON.stringify({error: String(e && e.stack || e)})); process.exit(0); });
