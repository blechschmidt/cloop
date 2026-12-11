// chat_scenarios.js — the Chat tab driven through the real bundle (Task 20536).
//
// A question is answered and shown as the answer alone; an instruction's reply
// shows the command it ran under it; a refusal shows its reason. A spoken
// message is transcribed and then sent as if typed, to the project that is
// open — the hub's own transcription when it has one, otherwise /api/voice as
// a dry run, which only says what it heard. Clear forgets the conversation on
// the hub too.
//
// Run by TestDashboard_Chat. Each scenario returns a plain object; the Go side
// asserts on it. Printed as one JSON document.
//
// Usage: node chat_scenarios.js <domshim.js> <bundle.js>

'use strict';

const shimPath = process.argv[2];
const bundlePath = process.argv[3];

const settle = n => globalThis.__settle(n || 5);

function state(name, base) {
  return {
    goal: name + ' goal', status: 'idle', workdir: '/srv/' + name,
    plan: {goal: name + ' goal', tasks: [
      {id: base + 1, title: name + ' one', status: 'pending', priority: 1},
      {id: base + 2, title: name + ' two', status: 'pending', priority: 2},
    ]},
  };
}

// boot opens project beta (index 1) of three on the Chat tab, with routes
// answering as given, longest prefix first.
async function boot(routes, statuses) {
  for (const k of Object.keys(require.cache)) delete require.cache[k];
  require(shimPath);
  const h = globalThis.__harness;
  const names = ['alpha', 'beta', 'gamma'];
  h.projects = {multi_project: true, stats: {total_projects: 3},
    projects: names.map(n => ({name: n, path: '/srv/' + n, goal: n + ' goal', total_tasks: 2, done_tasks: 0, health: 'idle'}))};
  h.states = {0: state('alpha', 100), 1: state('beta', 200), 2: state('gamma', 300)};
  h.routes['/api/chat/history'] = [];
  for (const [prefix, body] of Object.entries(routes || {})) h.routes[prefix] = body;
  Object.assign(h.routeStatus, statuses || {});
  location.search = '?project=' + encodeURIComponent('/srv/beta') + '&tab=chat';
  require(bundlePath);
  document.dispatchEvent({type: 'DOMContentLoaded', target: document});
  await settle(8);
  const ws = h.sockets[h.sockets.length - 1];
  if (ws) { ws.open(); ws.deliver('task_update', JSON.parse(JSON.stringify(h.states[1]))); }
  await settle(3);
  const P = await window.panelAct('chat');
  await settle(3);
  return {h, P};
}

// rows are the chat's messages as the page holds them.
function rows() {
  const box = document.getElementById('chatMessages');
  // Messages only: the shim cannot remove the "Thinking…" line a browser
  // removes, since it keeps no tree to find it in by id.
  return (box.children || []).filter(r => String(r.className || '').indexOf('chat-bubble-row') >= 0).map(r => ({
    role: String(r.className || '').indexOf('assistant') >= 0 ? 'assistant' : 'user',
    html: String(r.innerHTML || ''),
  }));
}

function lastAssistant() {
  const r = rows().filter(x => x.role === 'assistant');
  return r.length ? r[r.length - 1].html : '';
}

function posted(h, path) {
  return h.requests.filter(r => r.method !== 'GET' && r.url.indexOf(path) === 0)
    .map(r => ({url: r.url, method: r.method, body: typeof r.body === 'string' ? r.body : null,
      fields: r.body && typeof r.body.get === 'function' ? {audio: !!r.body.get('audio'), execute: r.body.get('execute')} : null}));
}

const stateReads = h => h.requests.filter(r => r.url.indexOf('/api/state') === 0).length;

async function type(h, P, text) {
  document.getElementById('chatInput').value = text;
  await P.submit();
  await settle(5);
}

async function main() {
  const out = {};

  // 1. A question: the answer alone, sent for the open project.
  {
    const {h, P} = await boot({'/api/chat': {ok: true, kind: 'answer', response: 'Two tasks are left: #201 and #202.'}});
    const before = stateReads(h);
    await type(h, P, 'What is left to do?');
    out.question = {posts: posted(h, '/api/chat'), answer: lastAssistant(), rows: rows().length,
      state_reads: stateReads(h) - before, input: document.getElementById('chatInput').value};
  }

  // 2. An instruction: what the command printed, the command under it, and
  //    the plan read again.
  {
    const {h, P} = await boot({'/api/chat': {ok: true, kind: 'command', action: 'task add "Write the README" --auto',
      response: 'Added task 203: Write the README'}});
    const before = stateReads(h);
    await type(h, P, 'add a task to write the README');
    out.command = {answer: lastAssistant(), state_reads: stateReads(h) - before};
  }

  // 3. A refusal before anything ran: its reason, as an error, and the
  //    credential dialog's toast.
  {
    const {h, P} = await boot({'/api/chat': {error: 'No active grant gives the sandbox a Claude credential.',
      code: 'harness_credential_missing'}}, {'/api/chat': 409});
    await type(h, P, 'What is left?');
    out.refusal = {answer: lastAssistant(), toast: String(document.getElementById('toast').textContent || '')};
  }

  // 4. Spoken, where the hub transcribes: the words are sent as the message.
  {
    const {h, P} = await boot({
      '/api/dictate': {available: true, backend: 'groq', can_add_tasks: true},
      '/api/transcribe': {ok: true, text: 'what is left to do?'},
      '/api/chat': {ok: true, kind: 'answer', response: 'Two tasks.'},
    });
    await P.toggleVoice();
    await settle(2);
    P.stopVoice();
    await settle(10);
    out.spoken = {transcribe: posted(h, '/api/transcribe'), chat: posted(h, '/api/chat'), voice: posted(h, '/api/voice'),
      answer: lastAssistant(), mic_live: h.micTracks.some(t => t.live)};
  }

  // 5. Spoken, where it does not: /api/voice as a dry run says what it heard.
  {
    const {h, P} = await boot({
      '/api/dictate': {available: false, reason: 'no speech-to-text key'},
      '/api/voice': {ok: true, output: 'cloop listen — voice/NLP task input\n\nTranscription:\n  "show me task 202"\n\nDetected intent: list_tasks\n(dry-run — not executing)'},
      '/api/chat': {ok: true, kind: 'answer', response: 'Task 202 is pending.'},
    });
    await P.toggleVoice();
    await settle(2);
    P.stopVoice();
    await settle(10);
    out.fallback = {voice: posted(h, '/api/voice'), chat: posted(h, '/api/chat'), answer: lastAssistant()};
  }

  // 6. Nothing heard: no message is sent.
  {
    const {h, P} = await boot({
      '/api/dictate': {available: true},
      '/api/transcribe': {error: {code: 'INVALID_INPUT', message: 'no speech was recognised'}},
    }, {'/api/transcribe': 400});
    await P.toggleVoice();
    await settle(2);
    P.stopVoice();
    await settle(10);
    out.unheard = {chat: posted(h, '/api/chat'), answer: lastAssistant()};
  }

  // 7. A recording cancelled is not sent anywhere.
  {
    const {h, P} = await boot({'/api/dictate': {available: true}, '/api/transcribe': {ok: true, text: 'x'}});
    await P.toggleVoice();
    await settle(2);
    P.cancelVoice();
    await settle(10);
    out.cancelled = {transcribe: posted(h, '/api/transcribe'), chat: posted(h, '/api/chat'), mic_live: h.micTracks.some(t => t.live)};
  }

  // 8. Clear forgets the conversation on the hub as well as on screen.
  {
    const {h, P} = await boot({'/api/chat': {ok: true, kind: 'answer', response: 'ok'}});
    await type(h, P, 'hello');
    P.clear();
    await settle(3);
    out.clear = {deleted: posted(h, '/api/chat/history'), html: String(document.getElementById('chatMessages').innerHTML || '')};
  }

  process.stdout.write(JSON.stringify(out));
}

main().catch(e => {
  process.stdout.write(JSON.stringify({fatal: String(e && e.stack || e)}));
  process.exit(1);
});
