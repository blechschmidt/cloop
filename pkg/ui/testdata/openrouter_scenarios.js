// openrouter_scenarios.js — drives the real dashboard bundle with an
// OpenRouter project (Task 20551).
//
// The Overview's cost card prices an OpenRouter project's tokens from
// OpenRouter's catalog, which the deferred panel reads once the caller is
// known to hold config.write, and redraws when the prices arrive. The figures
// of the person's own key are read once when a view first shows them and then
// arrive by push (openrouter_key): the page never asks again on its own. A
// caller who may keep no key of their own never asks.
//
// Run by TestDashboard_OpenRouter* in openrouter_frontend_test.go.
// Usage: node openrouter_scenarios.js <domshim.js> <bundle.js>

'use strict';

const shimPath = process.argv[2];
const bundlePath = process.argv[3];

const MODELS = '/api/openrouter/models';
const KEY = '/api/openrouter/key';
const wait = ms => new Promise(r => setTimeout(r, ms));

const MAINTAINER = {oidc_enabled: true, authenticated: true, role: 'maintainer',
  permissions: ['project.read', 'config.write', 'secret.own'],
  global_permissions: ['project.read', 'config.write', 'secret.own', 'project.write']};
const VIEWER = {oidc_enabled: true, authenticated: true, role: 'viewer',
  permissions: ['project.read'], global_permissions: ['project.read']};

const HOSTILE = '<img src=x onerror="window.__xss=1">';
const CATALOG = {fetched_at: '2026-12-14T00:00:00Z', models: [
  {slug: 'anthropic/claude-opus-5.5', name: 'Anthropic: Claude Opus 5.5', context_length: 1000000,
    prompt_per_mtok: 4, completion_per_mtok: 20},
  {slug: 'openrouter/auto', name: HOSTILE, context_length: 2000000, prompt_per_mtok: null, completion_per_mtok: null},
]};
const figures = (left, name) => ({has_key: true, secret_id: 'sec_1', secret_name: name || 'openrouter-key-alice', keys: 1,
  limit: 50, limit_remaining: left, limit_reset: 'monthly', usage: 50 - left, usage_daily: 1.25,
  free_model_requests: {used: 3, limit: 1000, remaining: 997}, fetched_at: '2026-12-14T00:00:00Z'});

async function boot(me, model) {
  for (const k of Object.keys(require.cache)) delete require.cache[k];
  require(shimPath);
  const h = globalThis.__harness;
  h.projects = {multi_project: false, stats: {}, projects: [{name: 'app', path: '/srv/app', goal: 'ship', health: 'idle'}]};
  h.me = me;
  h.states[0] = {goal: 'ship', provider: 'openrouter', model: model || 'anthropic/claude-opus-5.5', status: 'idle',
    total_input_tokens: 1000000, total_output_tokens: 500000, plan: {goal: 'ship', tasks: []}};
  h.routes[MODELS] = CATALOG;
  h.routes[KEY] = figures(31.5);
  require(bundlePath);
  await globalThis.__settle(5);
  const sock = h.sockets[h.sockets.length - 1];
  sock.open();
  await globalThis.__settle(5);
  return {h, sock};
}

// known has the page read /api/me, as a hub_disk push makes it.
async function known(sock) {
  sock.deliver('hub_disk', {});
  await globalThis.__settle(10);
}

function costCard() {
  const card = document.getElementById('statCostCard');
  return {shown: card.style.display !== 'none', text: String(document.getElementById('statCost').textContent || '')};
}

const asked = (h, path) => h.requests.filter(r => String(r.url).split('?')[0] === path).length;

const scenarios = {
  // The cost card has no price for an OpenRouter model until the catalog has
  // one; then it shows $4 a million in and $20 out: $4 + $10.
  async the_cost_card_is_priced_from_the_catalog() {
    const {h, sock} = await boot(MAINTAINER);
    const before = costCard();
    await known(sock);
    return {before, after: costCard(), models: asked(h, MODELS), xss: window.__xss || null};
  },

  // A model the catalog does not price — a router's variable price — has no
  // estimate rather than a wrong one.
  async an_unpriced_model_has_no_estimate() {
    const {sock} = await boot(MAINTAINER, 'openrouter/auto');
    await known(sock);
    return {after: costCard()};
  },

  // The Budget tab reads the key's figures once; a push redraws them, and the
  // page does not ask again, however long it is left open.
  async the_figures_arrive_by_push() {
    const {h, sock} = await boot(MAINTAINER);
    const sockets = () => h.sockets.length;
    await known(sock);
    await window.panelAct('budget', 'loadOpenRouterKey');
    await globalThis.__settle(10);
    const first = String(document.getElementById('orBudgetKey').innerHTML || '');
    const askedFirst = asked(h, KEY);
    // On the socket the page has now: reading /api/me may have opened another.
    h.sockets[h.sockets.length - 1].deliver('openrouter_key', figures(12.75, HOSTILE));
    await globalThis.__settle(5);
    await wait(1500);
    await globalThis.__settle(5);
    const pushed = String(document.getElementById('orBudgetKey').innerHTML || '');
    return {first, pushed, askedFirst, askedAfter: asked(h, KEY), xss: window.__xss || null, sockets: sockets()};
  },

  // Someone who may keep no key of their own is never asked about one, and
  // a viewer's cost card is not priced from a catalog they may not read.
  async a_viewer_asks_nothing() {
    const {h, sock} = await boot(VIEWER);
    await known(sock);
    await window.panelAct('budget', 'loadOpenRouterKey');
    await globalThis.__settle(10);
    return {key: asked(h, KEY), models: asked(h, MODELS), after: costCard()};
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
  process.exit(0);
})();
