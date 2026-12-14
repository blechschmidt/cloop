// harness_card_scenarios.js — the project's credential card and its dialog,
// as each provider words them (Task 20552).
//
// The card on the Overview and the dialog behind it are deferred/harness.js,
// which the hub answers for every provider whose sandbox needs a credential.
// An openrouter project's card asks for the person's OpenRouter key: it is
// titled for it, takes an sk-or-v1-… key when one is pasted, lists the hub's
// OpenRouter models and offers no per-project narrowing, which the relay does
// not apply to OpenRouter. A claudecode project's card is unchanged.
//
// The panel is built straight from its factory (window.cloopHarnessPanel)
// with the helpers the bundle hands it, under testdata/domshim.js, so what is
// asserted is the wording each view gets and not the bundle around it.
//
// Run by TestDashboard_CredentialCardIsWordedForItsProvider in
// openrouter_frontend_test.go.
// Usage: node harness_card_scenarios.js <domshim.js> <harness.js>

'use strict';

const shimPath = process.argv[2];
const panelPath = process.argv[3];

const settle = () => new Promise(r => setTimeout(r, 0));

function view(provider) {
  const openrouter = provider === 'openrouter';
  return {
    project: '/srv/shop', grant_target: '/srv/shop', applies: true, state: 'ok', provider: provider,
    executor: {id: 'edge-1', kind: 'remote', isolates: true},
    needed: [[openrouter ? 'OPENROUTER_API_KEY' : 'CLAUDE_CODE_OAUTH_TOKEN']],
    satisfied_by: {grant_id: 'g1', secret_id: 's1', secret_name: openrouter ? 'openrouter-alice' : 'claude-alice',
      owner: 'alice@example.com', expires_at: null, keys: [openrouter ? 'OPENROUTER_API_KEY' : 'CLAUDE_CODE_OAUTH_TOKEN']},
    candidates: [], can_paste: true, personal: true, default_ttl_minutes: 43200, max_ttl_minutes: 129600,
    relay: {on: true, relayed: true, listener: 'git_proxy', kind: openrouter ? 'openrouter_key' : 'oauth_token',
      models: openrouter ? ['anthropic/*', 'openai/*'] : ['claude-*'],
      hub_models: openrouter ? ['anthropic/*', 'openai/*'] : ['claude-*']},
  };
}

async function scenario(provider) {
  for (const k of Object.keys(require.cache)) delete require.cache[k];
  require(shimPath);
  require(panelPath);
  const d = view(provider);
  const panel = window.cloopHarnessPanel({
    api: () => Promise.resolve(d),
    apiMethod: () => Promise.resolve(d),
    esc: s => String(s),
    toast: () => {},
    openOverlay: () => {},
    closeOverlay: () => {},
    idx: () => 0,
  });
  await panel.load();
  await settle();
  const el = id => document.getElementById(id);
  const card = {label: el('harnessCredLabel').textContent, title: el('harnessCredCard').title,
    relay: el('harnessCredRelay').textContent};
  await panel.load({open: true, idx: 0});
  await settle();
  return {
    card,
    dialog: {
      title: el('hcTitle').textContent,
      intro: el('hcIntro').textContent,
      placeholder: el('hcToken').placeholder,
      hint: el('hcPasteHint').textContent,
      relay: el('hcRelay').innerHTML,
      none: el('hcSecret').innerHTML,
    },
  };
}

(async () => {
  const out = {};
  for (const p of ['openrouter', 'claudecode']) {
    try {
      out[p] = await scenario(p);
    } catch (e) {
      out[p] = {error: String(e && e.stack || e)};
    }
  }
  process.stdout.write(JSON.stringify(out));
})();
