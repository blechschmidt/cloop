// ── Settings tab ────────────────────────────────────────────────────────────
//
// Configuration: the default provider and each provider's model and key, the
// hub's speech-to-text key, single sign-on (Task 20308), telemetry collection
// (Task 20311), teams (Task 20478), GitHub Apps (Task 20306), the USB hardware of enrolled devices
// (Task 20345), CI/CD pipeline federation (Task 20278), the display-glasses
// link (Task 20194), this hub's build, hidden projects and the reset.
//
// Fetched on the tab's first open since Task 20386 (static.go,
// deferredScripts), markup included: first paint has no room for a tab most
// sessions never open, and an admin's half of it was the bulk of the bundle's
// admin code. It was 14-settings.js, 32-oidc.js, 32-cicd.js, 33-glasses.js and
// the Settings halves of 30-telemetry.js, 32-githubapp.js and 23-executors.js.
// The build section (29-build.js) and the hidden-projects button (05-projects.js)
// stay in the bundle, which draws them elsewhere too; their markup is here and
// names those resident functions as bundle actions (data-action), which the
// document-wide dispatcher in 00-core.js routes like any other (Task 20408).
//
// It runs outside the dashboard's IIFE, so it is handed the helpers it calls,
// and the only name it puts on window is the factory.
(function () {
  'use strict';

  window.cloopSettingsPanel = function (h) {
    const {api, apiMethod, esc, toast, canGlobal, pUrl, relTime, refreshState} = h;
    // ok turns an error body into a rejection. api() resolves one — only a 401
    // and a 403 reject — so a success path that does not check reports a
    // refusal as done: Task 20386 found the Store-a-secret dialog saying
    // "Secret stored" over a 400.
    const ok = d => { if (d && d.error) throw new Error(d.error); return d; };

    // ── Settings ─────────────────────────────────────────────────────────────────

    // The provider cards (Default Provider to Ollama) show and save the open
    // project's configuration, what `cloop config set` writes in its directory.
    // They are proj-only (Task 20508): on a hub of several projects with none
    // open they showed the hub's own project's and saved a key there, under a
    // tab that calls itself global. So with none open nothing is read, and
    // neither save nor the reset below sends anything.
    const noProject = () => h.pidx() === null;

    function loadConfig() {
      if (noProject()) return;
      api(pUrl('/api/config')).then(cfg => {
        if (cfg.error) return;
        // Provider
        const provSel = document.getElementById('cfgProvider');
        if (cfg.provider) provSel.value = cfg.provider;
        // ClaudeCode
        document.getElementById('cfgCCModel').value = cfg.claudecode?.model || '';
        // GitHub Copilot (Task 20447)
        document.getElementById('cfgCopilotModel').value = cfg.copilot?.model || '';
        // OpenRouter (Task 20551).
        document.getElementById('cfgOpenRouterModel').value = cfg.openrouter?.model || '';
        // Anthropic
        document.getElementById('cfgAnthropicModel').value = cfg.anthropic?.model || '';
        document.getElementById('cfgAnthropicBase').value  = cfg.anthropic?.base_url || '';
        const antKeyEl = document.getElementById('anthropicKeyStatus');
        antKeyEl.innerHTML = cfg.anthropic?.has_key
          ? '<span class="badge complete" style="font-size:10px">key set</span>'
          : '<span class="badge unknown"  style="font-size:10px">no key</span>';
        // OpenAI
        document.getElementById('cfgOpenAIModel').value = cfg.openai?.model || '';
        document.getElementById('cfgOpenAIBase').value  = cfg.openai?.base_url || '';
        const oaiKeyEl = document.getElementById('openaiKeyStatus');
        oaiKeyEl.innerHTML = cfg.openai?.has_key
          ? '<span class="badge complete" style="font-size:10px">key set</span>'
          : '<span class="badge unknown"  style="font-size:10px">no key</span>';
        // Ollama
        document.getElementById('cfgOllamaBase').value  = cfg.ollama?.base_url || '';
        document.getElementById('cfgOllamaModel').value = cfg.ollama?.model || '';
      }).catch(() => {});
    }

    function saveConfigField(key, value) {
      if (value === undefined || value === null || noProject()) return;
      api(pUrl('/api/config/set'), {key, value}).then(d => {
        if (d.ok) { toast('Saved: '+key, 'ok'); loadConfig(); }
        else toast(d.error||'Save failed', 'err');
      }).catch(() => toast('Request failed', 'err'));
    }

    function saveAnthropicCfg() {
      const key   = document.getElementById('cfgAnthropicKey').value.trim();
      const model = document.getElementById('cfgAnthropicModel').value.trim();
      const base  = document.getElementById('cfgAnthropicBase').value.trim();
      const saves = [];
      if (key)   saves.push(saveConfigField('anthropic.api_key', key));
      if (model) saves.push(saveConfigField('anthropic.model',   model));
      if (base)  saves.push(saveConfigField('anthropic.base_url', base));
      if (!saves.length) { toast('Nothing to save', 'info'); return; }
      Promise.all(saves).then(() => { document.getElementById('cfgAnthropicKey').value = ''; loadConfig(); });
    }

    function saveOpenAICfg() {
      const key   = document.getElementById('cfgOpenAIKey').value.trim();
      const model = document.getElementById('cfgOpenAIModel').value.trim();
      const base  = document.getElementById('cfgOpenAIBase').value.trim();
      const saves = [];
      if (key)   saves.push(saveConfigField('openai.api_key', key));
      if (model) saves.push(saveConfigField('openai.model',   model));
      if (base)  saves.push(saveConfigField('openai.base_url', base));
      if (!saves.length) { toast('Nothing to save', 'info'); return; }
      Promise.all(saves).then(() => { document.getElementById('cfgOpenAIKey').value = ''; loadConfig(); });
    }

    function saveOllamaCfg() {
      const base  = document.getElementById('cfgOllamaBase').value.trim();
      const model = document.getElementById('cfgOllamaModel').value.trim();
      const saves = [];
      if (base)  saves.push(saveConfigField('ollama.base_url', base));
      if (model) saves.push(saveConfigField('ollama.model',    model));
      if (!saves.length) { toast('Nothing to save', 'info'); return; }
      Promise.all(saves).then(() => loadConfig());
    }

    // ── Speech-to-text credential (Task 20250) ───────────────────────────────────
    //
    // Deliberately not pUrl(): this key is hub-wide. The dictate button and the
    // glasses call /api/transcribe with no project index, so a key filed under the
    // selected project would save, report success, and never be read by anything.
    // /api/config/stt is global-scoped for exactly that reason.

    function renderSTTSettings(d) {
      const status = document.getElementById('sttKeyStatus');
      const note   = document.getElementById('sttStatusNote');
      const clear  = document.getElementById('sttClearBtn');
      if (!status || !note || !clear) return;

      status.innerHTML = d.has_key
        ? '<span class="badge complete" style="font-size:10px">key set</span>'
        : '<span class="badge unknown"  style="font-size:10px">no key</span>';

      // Only offer to clear what we actually stored. A key arriving from
      // GROQ_API_KEY is the environment's, and a button promising to remove it
      // would do nothing and look broken.
      clear.style.display = d.stored ? '' : 'none';

      const parts = [];
      if (d.available) {
        parts.push('Dictation is enabled.');
        if (d.from_env) {
          parts.push('The key is coming from the <code>GROQ_API_KEY</code> environment variable; ' +
                     'saving one here takes precedence over it.');
        }
        if (d.endpoint) parts.push('Endpoint: <code>' + esc(d.endpoint) + '</code>');
      } else {
        parts.push('Dictation is disabled — the Dictate button stays hidden until a key is set.');
        if (d.reason) parts.push(esc(d.reason));
      }
      note.innerHTML = parts.join('<br>');
    }

    function loadSTTSettings() {
      api('/api/config/stt').then(d => {
        if (!d || d.error) return;
        renderSTTSettings(d);
      }).catch(() => {});
    }

    function saveSTTCfg() {
      const input = document.getElementById('cfgGroqKey');
      const key = input.value.trim();
      if (!key) { toast('Enter an API key first', 'info'); return; }
      apiMethod('PUT', '/api/config/stt', {groq_api_key: key}).then(d => {
        if (d && d.error) { toast(d.error, 'err'); return; }
        input.value = '';           // never leave a credential sitting in the DOM
        toast('Speech-to-text key saved', 'ok');
        renderSTTSettings(d);
        // The Tasks tab decides once at load whether to show its Dictate button,
        // so re-ask now that the answer has changed — otherwise the key works but
        // the button the user came here to enable stays hidden until a reload.
        if (window.initTaskDictation) window.initTaskDictation();
      }).catch(() => toast('Request failed', 'err'));
    }

    function clearSTTCfg() {
      if (!confirm('Remove the stored speech-to-text key? Dictation stops working until a new one is set.')) return;
      apiMethod('DELETE', '/api/config/stt').then(d => {
        if (d && d.error) { toast(d.error, 'err'); return; }
        toast('Speech-to-text key removed', 'ok');
        renderSTTSettings(d);
        if (window.initTaskDictation) window.initTaskDictation();
      }).catch(() => toast('Request failed', 'err'));
    }

    // confirmReset resets the open project. Its Danger Zone section is
    // proj-only (Task 20508): on a hub of several projects with none open the
    // request would be answered for the hub's own project, which nobody chose,
    // so the section is offered once a project is in view.
    function confirmReset() {
      if (noProject()) return;
      if (!confirm('Reset project state? This clears step history and resets status. Goal and config are preserved.')) return;
      api(pUrl('/api/reset'), {}).then(d => {
        if (d.ok) { toast('Project reset', 'ok'); refreshState(); }
        else toast(d.error||'Reset failed', 'err');
      }).catch(() => toast('Request failed', 'err'));
    }


    // The two single-field saves, which inline handlers used to spell out.
    function saveProvider() {
      return saveConfigField('provider', document.getElementById('cfgProvider').value);
    }
    function saveCCModel() {
      return saveConfigField('claudecode.model', document.getElementById('cfgCCModel').value);
    }
    function saveCopilotModel() {
      return saveConfigField('copilot.model', document.getElementById('cfgCopilotModel').value);
    }
    // OpenRouter's model (Task 20551): a slug, or empty to clear it. The
    // field searches OpenRouter's catalog once it is clicked or typed in —
    // the picker is deferred/openrouter.js, fetched then rather than with
    // every visit to Settings.
    function saveOpenRouterModel() {
      return saveConfigField('openrouter.model', (document.getElementById('cfgOpenRouterModel').value || '').trim());
    }
    function pickOpenRouterModel() {
      h.panelAct('openrouter', 'pick', 'cfgOpenRouterModel');
    }

    // Single sign-on settings (Task 20308).
    //
    // The panel that edits ui.oidc. Three things make it different from the other
    // Settings sections, and all three come from the same property: this is the
    // block that decides who can sign in, and it is read at startup rather than
    // per request.
    //
    //  1. It refuses rather than warns. The backend validates a prospective block
    //     through the constructors the next startup will run, so a save that would
    //     stop the hub booting comes back as a 400 with the offending field named.
    //     This file's job is to put that message next to the right input.
    //
    //  2. It says when a save is not live yet. `restart_required` in the view is
    //     the answer to the one confusing thing about the feature — "I turned SSO
    //     on and nothing happened" — so it gets a banner rather than a footnote.
    //
    //  3. It never round-trips the client secret. The input is always blank on
    //     load; blank on save means "keep what is stored", and clearing needs the
    //     explicit button. So the panel cannot leak the credential into the DOM,
    //     and an operator editing the issuer cannot accidentally erase it.
    //
    // Bounds, role names and claim kinds all come from the server rather than being
    // written here, because they are already constants in pkg/config and pkg/authz.
    // A copy in this file would be the copy that goes stale, and the symptom would
    // be a form that accepts a value the next startup rejects.

    const oidcState = {
      // The last view the server sent. Role mappings are edited in place against
      // this copy, so the table is the model rather than the DOM being parsed.
      view: null,
      mappings: [],
    };

    function loadOIDCSettings() {
      // Gate the fetch as well as the panel. Without this an operator without
      // user.manage would 403 on every Settings visit, which shows up as a console
      // full of errors and a toast they can do nothing about.
      if (typeof canGlobal === 'function' && !canGlobal('user.manage')) {
        const panel = document.getElementById('oidcPanel');
        if (panel) panel.style.display = 'none';
        return Promise.resolve();
      }
      return api('/api/config/oidc').then(d => {
        if (!d || d.error) return;
        oidcState.view = d;
        oidcState.mappings = (d.role_mappings || []).map(m => Object.assign({}, m));
        renderOIDCSettings(d);
      }).catch(() => {});
    }

    function renderOIDCSettings(d) {
      const set = (id, value) => {
        const el = document.getElementById(id);
        if (el) el.value = value;
      };
      const check = (id, value) => {
        const el = document.getElementById(id);
        if (el) el.checked = !!value;
      };

      check('oidcEnabled', d.enabled);
      set('oidcIssuer', d.issuer || '');
      set('oidcClientId', d.client_id || '');
      set('oidcRedirectUrl', d.redirect_url || '');
      set('oidcScopes', (d.scopes || []).join(', '));
      set('oidcAdminEmails', (d.admin_emails || []).join(', '));
      set('oidcCookieSecure', d.cookie_secure || 'auto');
      check('oidcRequireIdp', d.require_idp);
      check('oidcRequireRbac', d.require_rbac);

      // The numeric fields show the effective default when unset rather than a
      // bare 0, because "0" reads as "no session lifetime" to someone who has not
      // read the config reference.
      const lim = d.limits || {};
      const num = (id, value, bound) => {
        const el = document.getElementById(id);
        if (!el) return;
        el.value = value || (bound ? bound.default : 0);
        if (bound) {
          // A field with a disable sentinel accepts a value below its lower bound,
          // so min would reject the very thing the label tells you to type.
          el.min = bound.disable !== undefined && bound.disable !== 0 ? bound.disable : bound.lower;
          el.max = bound.upper;
        }
      };
      num('oidcSessionTtl', d.session_ttl_hours, lim.session_ttl_hours);
      num('oidcIdleTimeout', d.idle_timeout_hours, lim.idle_timeout_hours);
      num('oidcRefreshInterval', d.refresh_interval_minutes, lim.refresh_interval_minutes);
      num('oidcMaxClaimAge', d.max_claim_age_minutes, lim.max_claim_age_minutes);
      num('oidcClockSkew', d.clock_skew_seconds, lim.clock_skew_seconds);
      num('oidcSudoMaxAge', d.sudo_max_age_minutes, lim.sudo_max_age_minutes);

      renderOIDCRoleOptions(d.roles || [], d.default_role || '');
      renderOIDCSecretState(d);
      renderOIDCStatus(d);
      renderOIDCRBAC(d);
      renderOIDCMappings();
    }

    // The select shows the saved value, unset included (Task 20395). It used to
    // pre-select "none" for an unset role, so saving any other field of the form
    // wrote default_role: none — which puts a role policy in force, and locked
    // out every identity without a mapping at the next restart.
    function renderOIDCRoleOptions(roles, selected) {
      const sel = document.getElementById('oidcDefaultRole');
      if (!sel) return;
      sel.innerHTML = '<option value="">unset — no default role written</option>' + roles.map(r => {
        const label = r === 'none' ? 'none — deny by default (recommended)' : r;
        return '<option value="' + esc(r) + '">' + esc(label) + '</option>';
      }).join('');
      sel.value = selected || '';
    }

    // renderOIDCRBAC says whether a role policy is in force: the hub's own
    // verdict in d.rbac (authz.Enforced, for this process and the saved block),
    // never worked out here from default_role and role_mappings.
    function renderOIDCRBAC(d) {
      const r = d.rbac || {};
      const btn = document.getElementById('oidcEnforceBtn');
      if (btn) btn.style.display = r.can_enforce ? '' : 'none';
      const note = document.getElementById('oidcRbacNote');
      if (!note) return;
      if (r.warning) {
        note.style.cssText = 'display:block;font-size:12px;padding:8px 10px;margin-bottom:8px;' +
          'border:1px solid var(--border);border-left:3px solid var(--red,#f85149);border-radius:4px';
        note.textContent = r.warning + (r.can_enforce
          ? ' Enforce deny-by-default writes default role none and keeps you and every admin email an admin.'
          : '');
      } else if (r.enforced && r.saved_enforced) {
        note.style.cssText = 'display:block;font-size:12px;color:var(--muted);margin-bottom:8px';
        const waiting = (r.awaiting_approval || []).length;
        note.textContent = 'RBAC is in force: a signed-in user who matches no mapping gets "' +
          (r.default_role || 'none') + '".' + (waiting ? ' ' + waiting + ' API token' +
          (waiting === 1 ? ' minted with no role policy in force is' : 's minted with no role policy in force are') +
          ' suspended until an admin approves ' + (waiting === 1 ? 'it' : 'each') + ' (Secrets → API tokens).' : '');
      } else {
        note.style.display = 'none';
        note.textContent = '';
      }
    }

    // oidcEnforce writes deny-by-default in one step: default role none, plus an
    // admin mapping for the caller unless they already are one. The question
    // names every API token the policy will suspend until an admin approves it:
    // minted while nobody's roles were checked (Task 20422).
    function oidcEnforce() {
      const waiting = (((oidcState.view || {}).rbac || {}).awaiting_approval) || [];
      const tokens = waiting.length ? '\n\n' + (waiting.length === 1 ? 'This API token was' : 'These ' +
        waiting.length + ' API tokens were') + ' minted with no role policy in force and will be suspended ' +
        'until an admin approves each (Secrets → API tokens):\n' + waiting.map(t => '  • ' + t.name + ' — ' +
        (t.roles || []).join(', ') + (t.created_by ? ', minted by ' + t.created_by : '')).join('\n') : '';
      if (!confirm('Enforce deny-by-default?\n\nAfter the next restart, a signed-in user who matches no ' +
        'role mapping gets nothing. Admin emails stay admins, and so do you.' + tokens)) return;
      return apiMethod('POST', '/api/config/oidc/enforce', {}).then(d => {
        if (!d || d.error) { toast(oidcErrText(d), 'err'); return; }
        oidcState.view = d;
        oidcState.mappings = (d.role_mappings || []).map(m => Object.assign({}, m));
        renderOIDCSettings(d);
        toast('Deny-by-default saved — restart the hub to enforce it', 'ok');
      }).catch(() => toast('Request failed', 'err'));
    }

    function renderOIDCSecretState(d) {
      const state = document.getElementById('oidcSecretState');
      const clearBtn = document.getElementById('oidcClearSecretBtn');
      if (clearBtn) clearBtn.style.display = d.client_secret_source === 'file' ? '' : 'none';
      if (!state) return;
      if (d.client_secret_source === 'env') {
        // Worth saying explicitly: on this hub a value typed into the box would be
        // stored and then overridden on every load, so the box is the wrong place
        // to change it.
        state.textContent = '— supplied by CLOOP_OIDC_CLIENT_SECRET; a value typed here is ignored';
      } else if (d.client_secret_set) {
        state.textContent = '— stored';
      } else {
        // "not set" read as an unfinished form, which is how an operator ends up
        // hunting for a credential that a public-client registration does not
        // have. The field is optional: with it empty the hub authenticates the
        // code exchange with PKCE alone.
        state.textContent = '— optional; not set, so this hub signs in as a public client using PKCE';
      }
    }

    function renderOIDCStatus(d) {
      const badge = document.getElementById('oidcStatus');
      if (badge) {
        if (d.active && d.active.enabled) {
          badge.innerHTML = d.active.idp_ready
            ? '<span class="badge complete">active</span>'
            : '<span class="badge failed" title="' + esc(d.active.error || '') + '">IdP unresolved</span>';
        } else {
          badge.innerHTML = '<span class="badge unknown">off</span>';
        }
      }

      const note = document.getElementById('oidcRestartNote');
      if (!note) return;
      if (!d.restart_required) {
        note.style.display = 'none';
        note.textContent = '';
        return;
      }
      // The authenticator is built once at startup, so a saved change is inert
      // until the process restarts. Saying which direction the gap runs matters:
      // "saved on, running off" is a hub still wide open.
      const running = d.active && d.active.enabled
        ? 'currently running SSO against ' + (d.active.issuer || 'an unnamed issuer')
        : 'currently running without SSO';
      note.style.display = '';
      note.style.cssText = 'display:block;font-size:12px;padding:8px 10px;margin-bottom:12px;' +
        'border:1px solid var(--border);border-left:3px solid var(--warn,#d29922);border-radius:4px';
      note.textContent = 'Saved, but not in force yet: this hub is ' + running +
        '. Restart the hub to apply the saved configuration.';
    }

    function renderOIDCMappings() {
      const body = document.getElementById('oidcMappingsBody');
      const empty = document.getElementById('oidcMappingsEmpty');
      if (!body) return;
      if (!oidcState.mappings.length) {
        body.innerHTML = '';
        if (empty) {
          const saved = oidcState.view && oidcState.view.rbac && oidcState.view.rbac.saved_enforced;
          empty.style.display = '';
          empty.textContent = saved
            ? 'No role mappings. Every signed-in user gets the default role above; admin emails still apply.'
            : 'No role mappings.';
        }
        return;
      }
      if (empty) empty.style.display = 'none';

      const claims = (oidcState.view && oidcState.view.claims) || ['group', 'role', 'email', 'sub'];
      const roles = (oidcState.view && oidcState.view.roles) || ['none', 'viewer', 'operator', 'maintainer', 'admin'];
      const options = (values, selected) => values.map(v =>
        '<option value="' + esc(v) + '"' + (v === selected ? ' selected' : '') + '>' + esc(v) + '</option>'
      ).join('');

      // Index-addressed handlers, never interpolated values: a project name or a
      // claim value with a quote in it would otherwise break out of the attribute.
      // This is the bug class that broke per-project switching four times.
      body.innerHTML = oidcState.mappings.map((m, i) =>
        '<tr>' +
          '<td><select class="form-select" data-oidc-field="claim" data-oidc-row="' + i + '">' +
            options(claims, m.claim) + '</select></td>' +
          '<td><input class="form-input" data-oidc-field="value" data-oidc-row="' + i + '" value="' +
            esc(m.value || '') + '" placeholder="cloop-admins"></td>' +
          '<td><select class="form-select" data-oidc-field="role" data-oidc-row="' + i + '">' +
            options(roles, m.role) + '</select></td>' +
          '<td><input class="form-input" data-oidc-field="project" data-oidc-row="' + i + '" value="' +
            esc(m.project || '') + '" placeholder="all"></td>' +
          '<td><input class="form-input" data-oidc-field="executor" data-oidc-row="' + i + '" value="' +
            esc(m.executor || '') + '" placeholder="all"></td>' +
          '<td><button class="btn danger" data-oidc-remove="' + i + '">Remove</button></td>' +
        '</tr>'
      ).join('');

      body.querySelectorAll('[data-oidc-field]').forEach(el => {
        el.addEventListener('change', () => {
          const row = parseInt(el.getAttribute('data-oidc-row'), 10);
          if (!oidcState.mappings[row]) return;
          oidcState.mappings[row][el.getAttribute('data-oidc-field')] = el.value;
        });
      });
      body.querySelectorAll('[data-oidc-remove]').forEach(el => {
        el.addEventListener('click', () => {
          oidcState.mappings.splice(parseInt(el.getAttribute('data-oidc-remove'), 10), 1);
          renderOIDCMappings();
        });
      });
    }

    function oidcAddMapping() {
      oidcState.mappings.push({claim: 'group', value: '', role: 'viewer', project: '', executor: ''});
      renderOIDCMappings();
    }

    function oidcNum(id) {
      const el = document.getElementById(id);
      if (!el) return 0;
      const n = parseInt(el.value, 10);
      return isNaN(n) ? 0 : n;
    }

    function oidcList(id) {
      const el = document.getElementById(id);
      if (!el) return [];
      return el.value.split(',').map(s => s.trim()).filter(Boolean);
    }

    function saveOIDCSettings() {
      return putOIDCSettings(false);
    }

    // putOIDCSettings saves the form. The hub refuses a save that would switch
    // RBAC on, or leave single sign-on without a policy, unless it says it means
    // to (Task 20395): that refusal is asked as a question, and resent only on yes.
    function putOIDCSettings(confirmed) {
      const secretEl = document.getElementById('oidcClientSecret');
      const body = {
        enabled: !!document.getElementById('oidcEnabled').checked,
        issuer: document.getElementById('oidcIssuer').value,
        client_id: document.getElementById('oidcClientId').value,
        redirect_url: document.getElementById('oidcRedirectUrl').value,
        scopes: oidcList('oidcScopes'),
        admin_emails: oidcList('oidcAdminEmails'),
        default_role: document.getElementById('oidcDefaultRole').value,
        role_mappings: oidcState.mappings,
        session_ttl_hours: oidcNum('oidcSessionTtl'),
        idle_timeout_hours: oidcNum('oidcIdleTimeout'),
        refresh_interval_minutes: oidcNum('oidcRefreshInterval'),
        max_claim_age_minutes: oidcNum('oidcMaxClaimAge'),
        clock_skew_seconds: oidcNum('oidcClockSkew'),
        sudo_max_age_minutes: oidcNum('oidcSudoMaxAge'),
        require_idp: !!document.getElementById('oidcRequireIdp').checked,
        require_rbac: !!document.getElementById('oidcRequireRbac').checked,
        cookie_secure: document.getElementById('oidcCookieSecure').value,
      };
      if (confirmed) body.confirm_rbac = true;
      // Only send the secret when one was typed. Absent means keep, which is what
      // makes every other field editable without re-entering a credential the
      // panel cannot display.
      const typed = secretEl ? secretEl.value.trim() : '';
      if (typed) body.client_secret = typed;

      return apiMethod('PUT', '/api/config/oidc', body).then(d => {
        if (oidcErrDetail(d, 'rbac_change') && !confirmed) {
          const msg = oidcErrText(d);
          if (confirm(msg.charAt(0).toUpperCase() + msg.slice(1) + '.')) return putOIDCSettings(true);
          return;
        }
        if (d && d.error) {
          oidcShowFieldError(d);
          return;
        }
        if (secretEl) secretEl.value = '';
        oidcState.view = d;
        oidcState.mappings = (d.role_mappings || []).map(m => Object.assign({}, m));
        renderOIDCSettings(d);
        toast(d.restart_required
          ? 'Saved — restart the hub to apply it'
          : 'Single sign-on settings saved', 'ok');
      }).catch(() => toast('Request failed', 'err'));
    }

    // oidcErrText pulls a human message out of either error shape the hub emits.
    //
    // jsonErr writes {"error": "..."} and apierror.WriteError writes
    // {"error": {code, message, details}}. These routes use the second, but a
    // middleware refusal on the way in — a body-size limit, a permission gate —
    // can produce the first, and "[object Object]" is a worse thing to show an
    // operator than either message.
    function oidcErrText(d) {
      if (!d || !d.error) return 'Request failed';
      if (typeof d.error === 'string') return d.error;
      return d.error.message || 'Request failed';
    }

    // oidcErrField is the input the hub blamed, if it named one.
    //
    // Reads errorDetail as well as error: parseAPIResponse now flattens an apierror
    // body to its message so ~100 render sites stop showing "[object Object]"
    // (Task 20320), and it parks the original object there precisely so the details
    // this needs survive the flattening.
    function oidcErrField(d) {
      return oidcErrDetail(d, 'field');
    }

    // oidcErrDetail reads one of the details an apierror body carries, from
    // either shape parseAPIResponse may leave it in.
    function oidcErrDetail(d, key) {
      if (!d) return '';
      var e = (d.error && typeof d.error !== 'string') ? d.error : d.errorDetail;
      return (e && e.details && e.details[key]) || '';
    }

    // oidcShowFieldError puts a refusal beside the input that caused it.
    //
    // The backend names the field in the error details precisely so this can focus
    // it: "issuer must be https" is actionable next to the issuer box and merely
    // annoying in a toast.
    function oidcShowFieldError(d) {
      const msg = oidcErrText(d);
      const note = document.getElementById('oidcStatusNote');
      if (note) {
        note.textContent = msg;
        note.style.color = 'var(--err,#f85149)';
      }
      const field = oidcErrField(d);
      const input = field ? document.getElementById(oidcFieldElementID(field)) : null;
      if (input) {
        input.focus();
        if (typeof input.scrollIntoView === 'function') {
          input.scrollIntoView({block: 'center', behavior: 'smooth'});
        }
      }
      toast(msg, 'err');
    }

    // oidcFieldElementID maps a config field name onto the input that edits it.
    function oidcFieldElementID(field) {
      const map = {
        issuer: 'oidcIssuer',
        client_id: 'oidcClientId',
        client_secret: 'oidcClientSecret',
        redirect_url: 'oidcRedirectUrl',
        cookie_secure: 'oidcCookieSecure',
        admin_emails: 'oidcAdminEmails',
        default_role: 'oidcDefaultRole',
        require_rbac: 'oidcRequireRbac',
        max_claim_age_minutes: 'oidcMaxClaimAge',
        clock_skew_seconds: 'oidcClockSkew',
        sudo_max_age_minutes: 'oidcSudoMaxAge',
      };
      return map[field] || '';
    }

    function oidcClearSecret() {
      if (!confirm('Remove the stored client secret? Sign-in will fail until a new one is set.')) return;
      apiMethod('PUT', '/api/config/oidc', {clear_client_secret: true}).then(d => {
        if (d && d.error) { toast(oidcErrText(d), 'err'); return; }
        oidcState.view = d;
        renderOIDCSettings(d);
        toast('Client secret removed', 'ok');
      }).catch(() => toast('Request failed', 'err'));
    }

    // oidcTestIssuer contacts the issuer currently in the box without saving it.
    //
    // Reachability is the one thing static validation cannot answer, and it is the
    // most common thing to get wrong — a fat-fingered tenant id is a perfectly
    // valid https URL that will fail every sign-in. Testing before saving turns
    // that from an outage into a line of red text.
    function oidcTestIssuer() {
      const note = document.getElementById('oidcTestNote');
      const issuer = document.getElementById('oidcIssuer').value.trim();
      if (note) {
        note.style.color = 'var(--muted)';
        note.textContent = 'Contacting ' + (issuer || 'the saved issuer') + '…';
      }
      api('/api/config/oidc/test', {issuer: issuer}).then(d => {
        if (!note) return;
        if (!d || (d.error && !('ok' in d))) {
          note.style.color = 'var(--err,#f85149)';
          note.textContent = oidcErrText(d);
          return;
        }
        if (d.ok) {
          note.style.color = 'var(--ok,#3fb950)';
          const keys = d.result ? d.result.signing_keys : 0;
          note.textContent = 'Reached ' + d.issuer + ' — ' + keys + ' usable signing key(s).';
          return;
        }
        note.style.color = 'var(--err,#f85149)';
        note.textContent = d.error + (d.remediation ? ' — ' + d.remediation : '');
      }).catch(() => {
        if (note) {
          note.style.color = 'var(--err,#f85149)';
          note.textContent = 'Request failed';
        }
      });
    }

    // ── collection policy (Task 20311) ──────────────────────────────────────────
    //
    // The switch that decides whether any of the above exists. Collection is off
    // unless an operator turns it on, and editing a YAML key and restarting was the
    // only way to do that — a poor place for the control of a feature whose subject
    // is what the hub records about its users.
    //
    // user.manage, which is admin-only. The markup carries data-global-perm so the
    // block is hidden for everyone else; the guard below keeps a reader without it
    // from also firing a request that can only 403.

    // An error answer resolves like any other body (api() normalises it to
    // {error}), so it is turned back into a failure here: rendered as a policy, a
    // refused save would read as collection switched off.
    function _telPolicyBody(d) {
      if (!d || d.error) throw new Error((d && d.error) || 'no answer');
      return d;
    }

    function _telPolicyNote(text) {
      const note = document.getElementById('telemetryPolicyNote');
      if (note) note.textContent = text;
    }
    const _telPolicyFailed = what => err => _telPolicyNote(what + ': ' + ((err && err.message) || err));

    function loadTelemetryPolicy() {
      if (!canGlobal('user.manage')) return Promise.resolve();
      return api('/api/config/telemetry')
        .then(_telPolicyBody)
        .then(_telRenderPolicy)
        .catch(_telPolicyFailed('Could not read the collection policy'));
    }

    function _telRenderPolicy(d) {
      const sources = Array.isArray(d.sources) ? d.sources : [];
      const enabled = !!d.enabled;
      const box = document.getElementById('telemetryPolicyEnabled');
      if (box) box.checked = enabled;

      const badge = document.getElementById('telemetryPolicyBadge');
      if (badge) {
        const on = sources.filter(s => s.collect).length;
        badge.textContent = !enabled
          ? (d.configured ? 'off' : 'off (default)')
          : (on === sources.length ? 'collecting' : 'collecting · ' + on + ' of ' + sources.length);
        badge.className = 'badge ' + (enabled ? 'running' : 'unknown');
      }

      // One checkbox per source, from the server's list: the set of front ends is a
      // Go constant, and a hardcoded pair here would be the copy that goes stale
      // the day a third one ships. Ticked from the stored selection, not from what
      // is collected now, so a narrowing reads the same while switched off.
      const host = document.getElementById('telemetryPolicySources');
      if (host) {
        host.innerHTML = sources.map(s => '<label class="tel-src"><input type="checkbox" data-tel-source="' +
          esc(s.name) + '"' + (s.selected ? ' checked' : '') + (enabled ? '' : ' disabled') + '>' +
          (s.name === 'glasses' ? 'display glasses' : esc(s.name)) + '</label>').join('');
      }

      const stored = d.stored || {};
      const chip = document.getElementById('telemetryPolicyStored');
      if (chip) {
        if (stored.error) {
          chip.textContent = 'stored: unknown (' + stored.error + ')';
        } else {
          const sess = (stored.sessions || 0) + (stored.sessions_capped ? '+' : '');
          chip.textContent = (stored.events || 0) + ' event(s) stored · ' + sess + ' session(s)' +
            (stored.oldest ? ' · oldest ' + _telTime(stored.oldest) : '');
        }
      }

      // The last clause is the one worth saying out loud: an operator switching
      // collection off for a privacy reason has not thereby deleted anything, and
      // the count above is what remains.
      _telPolicyNote((d.retention_days
        ? 'Events age out after ' + d.retention_days + ' day(s)'
        : 'Events are kept until the table fills') +
        '; the table holds at most ' + (d.max_rows || 0).toLocaleString() + ' rows' +
        '; turning collection off stops new events and deletes none — remove them with ' +
        'cloop hub telemetry prune.');
    }

    // onTelemetryPolicyToggle greys the per-source boxes while the master switch is
    // off, and ticks them all when it goes on with none ticked.
    //
    // The boxes show the stored selection, which is every front end on a hub that
    // never narrowed it, so normally they are already ticked. The fallback is not
    // cosmetic: with every box clear, ticking the master and pressing Save would
    // submit "collect, from nowhere", which is stored as off — the operator turns
    // the feature on and watches it stay off, with the form agreeing with them.
    function onTelemetryPolicyToggle() {
      const enabled = !!(document.getElementById('telemetryPolicyEnabled') || {}).checked;
      const boxes = Array.from(document.querySelectorAll('#telemetryPolicySources input[data-tel-source]'));
      const none = boxes.every(cb => !cb.checked);
      boxes.forEach(cb => {
        cb.disabled = !enabled;
        if (enabled && none) cb.checked = true;
      });
    }

    function saveTelemetryPolicy() {
      const enabled = !!(document.getElementById('telemetryPolicyEnabled') || {}).checked;
      const picked = [];
      document.querySelectorAll('#telemetryPolicySources input[data-tel-source]').forEach(cb => {
        if (cb.checked) picked.push(cb.getAttribute('data-tel-source'));
      });
      // Three cases; the middle one is the trap. An empty list sent with the master
      // on reaches the hub as "no restriction" and collects precisely what was just
      // unticked, so it is read as "no front end left to collect from", i.e. off.
      //
      // Switching the master off sends no source list at all, so a narrowing
      // survives being turned off and on again rather than silently widening.
      const body = enabled ? {enabled: picked.length > 0, sources: picked} : {enabled: false};

      const btn = document.getElementById('telemetryPolicySave');
      if (btn) btn.disabled = true;
      return apiMethod('PUT', '/api/config/telemetry', body)
        .then(_telPolicyBody)
        .then(d => {
          _telRenderPolicy(d);
          toast(d.enabled ? 'Telemetry collection on' : 'Telemetry collection off', 'ok');
        })
        .catch(_telPolicyFailed('Save failed'))
        .finally(() => { if (btn) btn.disabled = false; });
    }

    // ── Notifications (Task 20427) ──────────────────────────────────────────
    //
    // The webhooks the hub tells approvers through. A webhook URL is the
    // credential for its channel, so the hub never sends one back: a row shows
    // where it posts by host, and the form takes a new URL or leaves the field
    // empty to keep the stored one. Saving sends the whole list, as the hub
    // stores it; the notifier picks it up on its next pass.
    const notifyState = {view: null, editing: ''};

    function _notifyNote(text, bad) {
      const el = document.getElementById('notifyNote');
      if (el) { el.textContent = text || ''; el.style.color = bad ? 'var(--red)' : 'var(--muted)'; }
    }

    function loadNotifications() {
      if (!canGlobal('user.manage')) return Promise.resolve();
      return api('/api/config/notifications').then(ok).then(_notifyRender)
        .catch(err => _notifyNote('Could not read the notification settings: ' + ((err && err.message) || err), true));
    }

    function _notifyRender(d) {
      notifyState.view = d;
      const badge = document.getElementById('notifyBadge');
      const hooks = Array.isArray(d.webhooks) ? d.webhooks : [];
      if (badge) {
        badge.textContent = hooks.length ? hooks.length + ' webhook' + (hooks.length === 1 ? '' : 's') : 'off';
        badge.className = 'badge ' + (hooks.length ? 'running' : 'unknown');
      }
      const dash = document.getElementById('notifyDashboardURL');
      if (dash) { dash.value = d.dashboard_url || ''; dash.placeholder = d.link ? d.link.replace(/\/?\?approvals=1$/, '') : 'https://hub.example.com'; }
      const link = document.getElementById('notifyLink');
      if (link) link.textContent = d.link ? 'Messages link to ' + d.link : 'Messages carry no link: set the dashboard URL, or ui.external_url.';
      const evs = document.getElementById('notifyEvents');
      if (evs && !evs.childElementCount) {
        evs.innerHTML = (d.events || []).map(e => '<label class="tel-src"><input type="checkbox" data-notify-event="' +
          esc(e) + '" checked>' + esc(e) + '</label>').join('');
      }
      const type = document.getElementById('notifyType');
      if (type && !type.options.length) {
        type.innerHTML = (d.types || []).map(t => '<option value="' + esc(t) + '">' +
          esc({slack: 'Slack', teams: 'Microsoft Teams (Workflows)', discord: 'Discord', json: 'Generic JSON'}[t] || t) +
          '</option>').join('');
      }
      const list = document.getElementById('notifyList');
      if (list) {
        // In a frame of its own that scrolls on a phone, rather than the page.
        list.innerHTML = hooks.length ? '<div class="table-scroll" style="overflow-x:auto">' +
          '<table class="audit-table"><thead><tr><th>Name</th><th>Type</th><th>Posts to</th>' +
          '<th>Events</th><th>Deliveries</th><th></th></tr></thead><tbody>' + hooks.map(_notifyRow).join('') +
          '</tbody></table></div>'
          : '<div class="audit-empty">No webhooks. Approvers learn about requests only by opening the dashboard.</div>';
      }
      const refused = document.getElementById('notifyRefused');
      if (refused) {
        refused.style.display = (d.refused || []).length ? '' : 'none';
        refused.textContent = (d.refused || []).length ? 'Switched off at load: ' + d.refused.join('; ') : '';
      }
    }

    function _notifyRow(w) {
      const st = w.status || {};
      let health = (st.delivered || 0) + ' sent';
      if (st.dropped) health += ', ' + st.dropped + ' dropped';
      if (st.failures) health += ', retrying';
      if (st.last_error) health += '<br><span class="sec-count" title="' + esc(st.last_error_at || '') + '">' + esc(st.last_error) + '</span>';
      const name = esc(w.name);
      // A URL read from the environment is the operator's to set, on every
      // member; say so where it is missing on the one that answered.
      const unset = w.url_env && !w.url_env_set ? '<br><span class="sec-count">not set on this member</span>' : '';
      return '<tr><td>' + name + '</td><td>' + esc(w.type) + '</td><td>' + esc(w.destination) + unset + '</td>' +
        '<td>' + esc((w.events || []).length ? w.events.join(', ') : 'all') + '</td><td>' + health + '</td>' +
        '<td style="white-space:nowrap"><button class="btn" data-act="notifyTest" data-arg="' + name + '">Test</button> ' +
        '<button class="btn" data-act="notifyEdit" data-arg="' + name + '">Edit</button> ' +
        '<button class="btn danger" data-act="notifyRemove" data-arg="' + name + '">Remove</button></td></tr>';
    }

    // _notifyInputs is the list as the hub has it, in the shape PUT takes: no
    // URL, so each keeps its stored one.
    function _notifyInputs() {
      return ((notifyState.view && notifyState.view.webhooks) || []).map(w => ({
        name: w.name, type: w.type, events: w.events || [], allow_addresses: w.allow_addresses || [],
        ca_file: w.ca_file || '', timeout: w.timeout || '',
      }));
    }

    function _notifySave(webhooks, done) {
      const body = {webhooks};
      const dash = document.getElementById('notifyDashboardURL');
      if (dash) body.dashboard_url = dash.value.trim();
      return apiMethod('PUT', '/api/config/notifications', body).then(ok).then(d => {
        _notifyRender(d);
        _notifyNote('');
        toast(done || 'Notifications saved', 'ok');
      }).catch(err => _notifyNote('Save failed: ' + ((err && err.message) || err), true));
    }

    function notifyEdit(name) {
      const w = ((notifyState.view && notifyState.view.webhooks) || []).filter(x => x.name === name)[0];
      if (!w) return;
      notifyState.editing = name;
      const set = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
      set('notifyName', w.name); set('notifyType', w.type); set('notifyURL', '');
      set('notifyURLEnv', w.url_env || ''); set('notifyAllow', (w.allow_addresses || []).join(', '));
      const url = document.getElementById('notifyURL');
      if (url) url.placeholder = w.url_set ? 'stored — leave empty to keep it' : 'https://hooks.slack.com/services/…';
      document.querySelectorAll('#notifyEvents input[data-notify-event]').forEach(cb => {
        cb.checked = !(w.events || []).length || w.events.includes(cb.getAttribute('data-notify-event'));
      });
    }

    function notifyAdd() {
      const val = id => ((document.getElementById(id) || {}).value || '').trim();
      const name = val('notifyName').toLowerCase();
      if (!name) { _notifyNote('Name the webhook.', true); return; }
      const boxes = Array.from(document.querySelectorAll('#notifyEvents input[data-notify-event]'));
      const picked = boxes.filter(cb => cb.checked).map(cb => cb.getAttribute('data-notify-event'));
      if (!picked.length) { _notifyNote('Choose at least one event, or remove the webhook.', true); return; }
      const hook = {
        name, type: val('notifyType'), url: val('notifyURL'), url_env: val('notifyURLEnv'),
        events: picked.length === boxes.length ? [] : picked,
        allow_addresses: val('notifyAllow').split(/[\s,]+/).filter(Boolean),
      };
      const list = _notifyInputs().filter(w => w.name !== name && w.name !== notifyState.editing);
      const prev = _notifyInputs().filter(w => w.name === name)[0];
      if (prev) { hook.ca_file = prev.ca_file; hook.timeout = prev.timeout; }
      list.push(hook);
      return _notifySave(list, 'Webhook ' + name + ' saved').then(() => {
        notifyState.editing = '';
        ['notifyName', 'notifyURL', 'notifyURLEnv', 'notifyAllow'].forEach(id => {
          const el = document.getElementById(id); if (el) el.value = '';
        });
      });
    }

    function notifyRemove(name) {
      if (!confirm('Remove the webhook ' + name + '? The hub stops posting to it at once.')) return;
      return _notifySave(_notifyInputs().filter(w => w.name !== name), 'Webhook ' + name + ' removed');
    }

    function saveNotifyDashboard() { return _notifySave(_notifyInputs(), 'Dashboard link saved'); }

    function notifyTest(name) {
      _notifyNote('Sending a test message to ' + name + '…');
      return api('/api/config/notifications/test', {name}).then(ok)
        .then(() => { _notifyNote(''); toast('Test message delivered to ' + name, 'ok'); })
        .catch(err => _notifyNote('Test failed: ' + ((err && err.message) || err), true));
    }


    // _telTime renders a hub-side timestamp, as the Telemetry tab does.
    function _telTime(s) {
      return String(s || '').replace('T', ' ').replace(/\.\d+Z?$/, '').replace('Z', '');
    }

    // GitHub App connection (Task 20306): the Settings half. The project
    // Overview's repository assignment, the other half, stays in the bundle
    // (32-githubapp.js) because the Overview renders it on first paint.
    const ghAppState = {
      installations: [],   // discovered, awaiting a choice
      connectKey: '',      // the pasted PEM, held only until the secret is minted
      connectAppID: '',
      connectBaseURL: '',
      apps: [],            // stored github_app secrets
    };

    // ---------------------------------------------------------------------------
    // Settings: connect an App
    // ---------------------------------------------------------------------------

    // ghAppDiscover asks the hub where the pasted App is installed.
    //
    // Nothing is stored by this call. The key stays in ghAppState until the
    // operator picks an installation and the secret is minted, and is dropped
    // immediately afterwards.
    function ghAppDiscover() {
      const appID = (document.getElementById('ghAppId') || {}).value || '';
      const key = (document.getElementById('ghAppKey') || {}).value || '';
      const baseURL = (document.getElementById('ghAppBaseUrl') || {}).value || '';
      if (!appID.trim() || !key.trim()) {
        toast('App ID and private key are both required', 'error');
        return;
      }
      const out = document.getElementById('ghAppInstallations');
      if (out) out.innerHTML = '<div class="empty-state"><p>Asking GitHub…</p></div>';

      api('/api/github-app/installations', {
        app_id: appID.trim(),
        private_key: key,
        base_url: baseURL.trim(),
      }).then(d => {
        if (!d || d.error) {
          if (out) out.innerHTML = '<div style="color:var(--danger);font-size:12px">' +
            esc((d && d.error) || 'discovery failed') + '</div>';
          return;
        }
        ghAppState.installations = d.installations || [];
        ghAppState.connectKey = key;
        ghAppState.connectAppID = appID.trim();
        ghAppState.connectBaseURL = baseURL.trim();
        ghAppRenderInstallations();
      }).catch(e => {
        if (out) out.innerHTML = '<div style="color:var(--danger);font-size:12px">' +
          esc(String(e && e.message ? e.message : e)) + '</div>';
      });
    }

    function ghAppRenderInstallations() {
      const out = document.getElementById('ghAppInstallations');
      if (!out) return;
      const list = ghAppState.installations;
      if (!list.length) {
        out.innerHTML = '<div class="empty-state"><p>This App is not installed anywhere yet.</p></div>';
        return;
      }
      // "all" vs "selected" is worth showing: an operator who cannot reach a
      // repository needs to know whether to widen the installation or tick a box.
      out.innerHTML =
        '<div style="font-size:12px;color:var(--muted);margin-bottom:6px">' +
        'Choose the account whose repositories cloop should reach:</div>' +
        list.map(i =>
          '<div class="gh-install-row" style="display:flex;align-items:center;gap:10px;padding:6px 0">' +
            '<button class="btn btn-sm" data-act="ghAppSaveInstallation" data-arg="' + esc(String(i.id)) + '">Use</button>' +
            '<div><strong>' + esc(i.account) + '</strong> ' +
              '<span class="badge unknown" style="font-size:10px">' + esc(i.account_type) + '</span> ' +
              '<span style="font-size:11px;color:var(--muted)">installation ' + esc(String(i.id)) +
              ', covers ' + esc(i.repository_selection) + ' repositories</span>' +
            '</div>' +
          '</div>').join('');
    }

    // ghAppSaveInstallation mints the github_app secret for a chosen installation.
    function ghAppSaveInstallation(installationID) {
      const chosen = ghAppState.installations.find(i => String(i.id) === String(installationID));
      if (!chosen) return;
      const nameField = document.getElementById('ghAppName');
      const name = (nameField && nameField.value.trim()) ||
        ('github-' + String(chosen.account || 'app').toLowerCase().replace(/[^a-z0-9-]+/g, '-'));

      const payload = {
        app_id: Number(ghAppState.connectAppID),
        installation_id: chosen.id,
        private_key: ghAppState.connectKey,
      };
      if (ghAppState.connectBaseURL) payload.base_url = ghAppState.connectBaseURL;

      api('/api/secrets', {
        name: name,
        kind: 'github_app',
        payload: JSON.stringify(payload),
        metadata: {
          account: chosen.account,
          account_type: chosen.account_type,
          installation_id: String(chosen.id),
        },
        // Shared, not personal: an App connected by an admin is infrastructure the
        // whole hub grants from. A personal one would be invisible to every other
        // maintainer and could not be assigned to a shared project.
        personal: false,
      }).then(d => {
        if (!d || d.error) { toast((d && d.error) || 'could not store the App', 'error'); return; }
        toast('Connected ' + chosen.account, 'success');
        // The key is no longer needed anywhere in this page.
        ghAppState.connectKey = '';
        ghAppState.installations = [];
        ['ghAppKey', 'ghAppId', 'ghAppName', 'ghAppBaseUrl'].forEach(id => {
          const el = document.getElementById(id);
          if (el) el.value = '';
        });
        const out = document.getElementById('ghAppInstallations');
        if (out) out.innerHTML = '';
        loadGitHubApps();
      }).catch(e => toast(String(e && e.message ? e.message : e), 'error'));
    }

    // loadGitHubApps lists the github_app secrets this hub holds.
    function loadGitHubApps() {
      if (typeof canGlobal === 'function' && !canGlobal('secret.grant')) return Promise.resolve();
      return api('/api/secrets').then(d => {
        const secrets = (d && d.secrets) || [];
        ghAppState.apps = secrets.filter(s => s.kind === 'github_app');
        const el = document.getElementById('ghAppList');
        if (!el) return;
        if (!ghAppState.apps.length) {
          el.innerHTML = '<div class="empty-state"><p>No GitHub App connected yet.</p></div>';
          return;
        }
        el.innerHTML = ghAppState.apps.map(a => {
          const md = a.metadata || {};
          const where = md.account
            ? esc(md.account) + (md.account_type ? ' (' + esc(md.account_type) + ')' : '')
            : 'installation ' + esc(md.installation_id || '?');
          return '<div style="display:flex;align-items:center;gap:10px;padding:6px 0;' +
            'border-bottom:1px solid var(--border)">' +
            '<strong>' + esc(a.name) + '</strong>' +
            '<span style="font-size:11px;color:var(--muted)">' + where + '</span>' +
            '<span style="flex:1"></span>' +
            '<span style="font-size:11px;color:var(--muted)">' +
              esc(String(a.active_grants || 0)) + ' active grant(s)</span>' +
            '</div>';
        }).join('');
      }).catch(() => {});
    }


    // CI/CD pipeline federation panel (Task 20278).
    //
    // Lives on the Settings tab because that is where the task asked for it and
    // because the thing it edits is a deployment-wide policy, not a per-project
    // one. Every call here is global-scope — no pUrl() — for the same reason.
    //
    // The panel has four parts, in the order an operator needs them:
    //   1. the switch, plus whether there is actually a credential to relay with
    //   2. the allowlist, which is the security-relevant part
    //   3. live sessions, so "who is spending right now" is answerable
    //   4. recent exchanges, which is where a refused pipeline is diagnosed

    const ciState = {
      settings: null,
      rules: [],
      sessions: [],
      exchanges: [],
      runs: [],
      editing: null,   // rule id being edited, or null for "new"
      // The sandboxes the open form offers (Task 20548): executors that isolate
      // from the hub's host, and any the rule names that are not among them.
      // Checkboxes carry an index into this, never an id in an attribute.
      sandboxChoices: [],
      // Whether they are loaded: a form saved before then leaves the rule's
      // sandboxes as they are, rather than sending none.
      sandboxesLoaded: false,
    };

    // ---------------------------------------------------------------------------
    // settings
    // ---------------------------------------------------------------------------

    function ciRenderSettings(d) {
      ciState.settings = d;
      const status = document.getElementById('ciStatus');
      const note = document.getElementById('ciStatusNote');
      const snippet = document.getElementById('ciSnippet');
      if (!status || !note) return;

      status.innerHTML = d.enabled
        ? '<span class="badge complete" style="font-size:10px">enabled</span>'
        : '<span class="badge unknown" style="font-size:10px">disabled</span>';

      const parts = [];
      if (d.enabled) {
        // The order matters: a hub with federation on and nothing to relay with
        // answers every exchange with a 503, and the operator should learn that
        // here rather than from a pipeline three days later.
        if (!d.upstream_ready) {
          parts.push('<strong>No Anthropic credential to relay with.</strong> ' +
                     'Set <code>anthropic.api_key</code> above, or ' +
                     '<code>ui.ci.upstream_auth_token</code> in config.yaml — until then ' +
                     'every pipeline that relays gets a 503. Pipelines whose rule names sandboxes ' +
                     'need no credential here.');
        } else {
          parts.push('Pipelines federate at <code>' + esc(d.base_url.replace(/\/api\/ci\/anthropic$/, '')) +
                     '/api/ci/token</code> and relay through <code>' + esc(d.base_url) + '</code>.');
          parts.push('Relaying to ' + esc(d.upstream) + '.');
        }
        parts.push('Tokens must be minted with audience <code>' + esc(d.audience) + '</code>.');
      } else {
        parts.push('CI federation is off. The exchange and relay endpoints refuse, ' +
                   'whatever rules are listed below.');
      }
      if (d.error) {
        parts.push('<span style="color:var(--danger)">Service error: ' + esc(d.error) + '</span>');
      }
      note.innerHTML = parts.join('<br>');

      const toggle = document.getElementById('ciEnabled');
      if (toggle) toggle.checked = !!d.enabled;
      const aud = document.getElementById('ciAudience');
      if (aud && document.activeElement !== aud) aud.value = d.audience || '';
      const iss = document.getElementById('ciIssuer');
      if (iss && document.activeElement !== iss) iss.value = d.issuer || '';
      const models = document.getElementById('ciDefaultModels');
      if (models && document.activeElement !== models) {
        models.value = (d.default_models || []).join(', ');
      }
      if (snippet) snippet.textContent = d.snippet || '';
      const runsSnippet = document.getElementById('ciRunsSnippet');
      if (runsSnippet) runsSnippet.textContent = d.runs_snippet || '';
    }

    function loadCISettings() {
      if (typeof canGlobal === 'function' && !canGlobal('secret.grant')) return Promise.resolve();
      return api('/api/ci/config').then(d => {
        if (!d || d.error) return;
        ciRenderSettings(d);
      }).catch(() => {});
    }

    function saveCISettings() {
      const body = {
        enabled: !!document.getElementById('ciEnabled').checked,
        issuer: document.getElementById('ciIssuer').value.trim(),
        audience: document.getElementById('ciAudience').value.trim(),
        default_models: document.getElementById('ciDefaultModels').value
          .split(',').map(s => s.trim()).filter(Boolean),
      };
      apiMethod('PUT', '/api/ci/config', body).then(d => {
        if (d && d.error) { toast(d.error, 'err'); return; }
        toast('CI federation settings saved', 'ok');
        ciRenderSettings(d);
        loadCIRules();
        loadCISessions();
      }).catch(() => toast('Request failed', 'err'));
    }

    function copyCIRunsSnippet() { copyCISnippet('ciRunsSnippet'); }

    function copyCISnippet(id) {
      const el = document.getElementById(typeof id === 'string' ? id : 'ciSnippet');
      if (!el) return;
      const text = el.textContent || '';
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text)
          .then(() => toast('Workflow snippet copied', 'ok'))
          .catch(() => toast('Could not copy — select the text instead', 'info'));
        return;
      }
      toast('Copy is unavailable here — select the text instead', 'info');
    }

    // ---------------------------------------------------------------------------
    // rules
    // ---------------------------------------------------------------------------

    function ciMatcherSummary(r) {
      const bits = [];
      if (r.repository) bits.push('repo ' + esc(r.repository));
      if (r.ref) bits.push('ref ' + esc(r.ref));
      if (r.workflow) bits.push('workflow ' + esc(r.workflow));
      if (r.environment) bits.push('env ' + esc(r.environment));
      if (r.actor) bits.push('actor ' + esc(r.actor));
      if (r.event_name) bits.push('on ' + esc(r.event_name));
      if (r.condition) bits.push('<code>' + esc(r.condition) + '</code>');
      return bits.length ? bits.join(' · ') : '<em>matches nothing</em>';
    }

    function ciRenderRules() {
      const body = document.getElementById('ciRulesBody');
      const empty = document.getElementById('ciRulesEmpty');
      if (!body) return;
      if (!ciState.rules.length) {
        body.innerHTML = '';
        if (empty) {
          empty.style.display = '';
          empty.textContent = 'No pipelines are allowlisted. Until one is, every ' +
            'exchange is refused even with federation enabled.';
        }
        return;
      }
      if (empty) empty.style.display = 'none';

      body.innerHTML = ciState.rules.map((r, i) => {
        const state = r.broken
          ? '<span class="badge failed" title="' + esc(r.broken) + '">not in force</span>'
          : (r.enabled ? '<span class="badge complete">enabled</span>'
                       : '<span class="badge unknown">disabled</span>');
        const live = r.live_sessions
          ? ' <span class="badge running">' + r.live_sessions + ' live</span>' : '';
        const matched = r.last_matched_at && !r.last_matched_at.startsWith('0001')
          ? relTime(r.last_matched_at) : 'never';
        // Where its pipelines run their agent (Task 20548): in the sandboxes it
        // names, or on their own runners through the relay.
        // A rule taken off its last executor from the executor's side still
        // runs in sandboxes, and the hub refuses its runs until it names one.
        const sandboxes = (r.sandboxes || []).length
          ? '<div style="font-size:11px">Runs in ' + r.sandboxes.map(sb => esc(sb.name || sb.id) +
              (sb.missing ? ' <span class="badge failed">gone</span>' : '')).join(', ') +
            (r.project ? ' · tasks go to ' + esc(r.project) : '') + '</div>'
          : r.sandboxed
            ? '<div style="font-size:11px">Runs in sandboxes, but names none: its runs are refused until it does</div>'
            : '';
        return '<tr>' +
          '<td><strong>' + esc(r.name || '(unnamed)') + '</strong>' + live +
            '<div class="muted" style="font-size:11px">' + ciMatcherSummary(r) + '</div>' + sandboxes + '</td>' +
          '<td>' + state + '</td>' +
          '<td style="font-size:11px">' + (r.effective_models || []).map(esc).join('<br>') + '</td>' +
          '<td style="font-size:11px">' + r.effective_max_requests + ' req<br>' +
            Math.round(r.effective_ttl_seconds / 60) + ' min</td>' +
          '<td style="font-size:11px">' + esc(matched) + '</td>' +
          '<td><button class="btn btn-sm" data-ci-edit="' + i + '">Edit</button> ' +
            '<button class="btn btn-sm btn-danger" data-ci-delete="' + i + '">Delete</button></td>' +
          '</tr>';
      }).join('');

      // Listeners rather than inline onclick with interpolated data: a rule name
      // containing a quote has broken this dashboard before (Tasks 163, 20033),
      // and an index is the one thing that cannot carry a quote.
      body.querySelectorAll('[data-ci-edit]').forEach(btn => {
        btn.addEventListener('click', () => ciEditRule(+btn.getAttribute('data-ci-edit')));
      });
      body.querySelectorAll('[data-ci-delete]').forEach(btn => {
        btn.addEventListener('click', () => ciDeleteRule(+btn.getAttribute('data-ci-delete')));
      });
    }

    function loadCIRules() {
      if (typeof canGlobal === 'function' && !canGlobal('secret.grant')) return Promise.resolve();
      return api('/api/ci/rules').then(d => {
        if (!d || d.error) return;
        ciState.rules = d.rules || [];
        ciRenderRules();
      }).catch(() => {});
    }

    function ciFormValues() {
      const val = id => (document.getElementById(id) || {value: ''}).value.trim();
      const num = id => parseInt(val(id), 10) || 0;
      return {
        name: val('ciRuleName'),
        enabled: !!(document.getElementById('ciRuleEnabled') || {}).checked,
        repository: val('ciRuleRepo'),
        ref: val('ciRuleRef'),
        workflow: val('ciRuleWorkflow'),
        environment: val('ciRuleEnv'),
        actor: val('ciRuleActor'),
        event_name: val('ciRuleEvent'),
        condition: val('ciRuleCondition'),
        models: val('ciRuleModels').split(',').map(s => s.trim()).filter(Boolean),
        max_requests: num('ciRuleMaxRequests'),
        max_output_tokens: num('ciRuleMaxOutput'),
        ttl_seconds: num('ciRuleTTL') * 60,
        project: val('ciRuleProject'),
        sandboxes: ciState.sandboxesLoaded ? ciCheckedSandboxes() : undefined,
      };
    }

    // ciCheckedSandboxes is the executors ticked in the open form.
    function ciCheckedSandboxes() {
      const out = [];
      document.querySelectorAll('#ciRuleSandboxes [data-ci-sb]').forEach(cb => {
        const choice = ciState.sandboxChoices[+cb.getAttribute('data-ci-sb')];
        if (cb.checked && choice) out.push(choice.id);
      });
      return out;
    }

    // ciRenderSandboxChoices draws the form's executors, ticking those in named.
    function ciRenderSandboxChoices(named) {
      const box = document.getElementById('ciRuleSandboxes');
      if (!box) return;
      const ticked = new Set(named || []);
      if (!ciState.sandboxChoices.length) {
        box.innerHTML = '<span class="muted">No executor isolates its runs from this hub\u2019s host yet: ' +
          'add a container, a virtual executor or a device on the Executors tab.</span>';
        return;
      }
      box.innerHTML = ciState.sandboxChoices.map((c, i) =>
        '<label style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0">' +
          '<input type="checkbox" data-ci-sb="' + i + '"' + (ticked.has(c.id) ? ' checked' : '') + '>' +
          '<span style="overflow-wrap:anywhere">' + esc(c.name || c.id) + '</span>' +
          '<span class="muted" style="font-size:11px;overflow-wrap:anywhere">' + esc(c.kind || '') + ' · ' + esc(c.id) +
            (c.missing ? ' · no longer on this hub' : '') + '</span>' +
        '</label>').join('');
    }

    // ciLoadSandboxChoices fetches what the form may offer, then draws it with
    // named ticked. An executor the rule names that is not offered — it is
    // gone, or no longer isolates — is listed anyway, so saving does not drop
    // it unseen.
    function ciLoadSandboxChoices(named) {
      ciState.sandboxChoices = [];
      ciState.sandboxesLoaded = false;
      const box = document.getElementById('ciRuleSandboxes');
      if (box) box.innerHTML = '<span class="muted">Loading executors…</span>';
      return api('/api/executors').then(d => {
        const offered = ((d && d.executors) || []).filter(ex =>
          ['container', 'vm', 'remote'].includes(ex.isolation) && !ex.pool_runner);
        const ids = new Set(offered.map(ex => ex.id));
        ciState.sandboxChoices = offered.map(ex => ({id: ex.id, name: ex.name, kind: ex.kind}))
          .concat((named || []).filter(id => !ids.has(id)).map(id => ({id, missing: true})));
        ciState.sandboxesLoaded = true;
        ciRenderSandboxChoices(named);
      }).catch(() => {
        const box = document.getElementById('ciRuleSandboxes');
        if (box) box.innerHTML = '<span class="muted">The executors could not be listed; saving leaves the ' +
          'rule\u2019s sandboxes as they are.</span>';
      });
    }

    // ciLoadProjectChoices fills the project field's suggestions with the
    // projects this hub serves.
    function ciLoadProjectChoices() {
      const list = document.getElementById('ciRuleProjectList');
      if (!list) return;
      api('/api/projects').then(d => {
        list.innerHTML = ((d && d.projects) || []).filter(p => !p.parent)
          .map(p => '<option value="' + esc(p.path) + '">' + esc(p.name || p.path) + '</option>').join('');
      }).catch(() => {});
    }

    function ciSetForm(r) {
      const set = (id, v) => { const el = document.getElementById(id); if (el) el.value = v || ''; };
      set('ciRuleName', r.name);
      set('ciRuleRepo', r.repository);
      set('ciRuleRef', r.ref);
      set('ciRuleWorkflow', r.workflow);
      set('ciRuleEnv', r.environment);
      set('ciRuleActor', r.actor);
      set('ciRuleEvent', r.event_name);
      set('ciRuleCondition', r.condition);
      set('ciRuleModels', (r.models || []).join(', '));
      set('ciRuleMaxRequests', r.max_requests || '');
      set('ciRuleMaxOutput', r.max_output_tokens || '');
      set('ciRuleTTL', r.ttl_seconds ? Math.round(r.ttl_seconds / 60) : '');
      set('ciRuleProject', r.project);
      const en = document.getElementById('ciRuleEnabled');
      if (en) en.checked = r.enabled !== false;
      const testOut = document.getElementById('ciRuleTestResult');
      if (testOut) testOut.innerHTML = '';
      const title = document.getElementById('ciRuleFormTitle');
      if (title) title.textContent = ciState.editing ? 'Edit pipeline rule' : 'Add pipeline rule';
      ciLoadSandboxChoices((r.sandboxes || []).map(sb => sb.id));
      ciLoadProjectChoices();
    }

    function ciEditRule(i) {
      const r = ciState.rules[i];
      if (!r) return;
      ciState.editing = r.id;
      ciSetForm(r);
      const form = document.getElementById('ciRuleForm');
      if (form) { form.style.display = ''; form.scrollIntoView({behavior: 'smooth', block: 'nearest'}); }
    }

    function ciNewRule() {
      ciState.editing = null;
      ciSetForm({enabled: true});
      const form = document.getElementById('ciRuleForm');
      if (form) form.style.display = '';
    }

    function ciCancelRule() {
      ciState.editing = null;
      const form = document.getElementById('ciRuleForm');
      if (form) form.style.display = 'none';
    }

    // confirmed is what the person agreed to after the hub asked: {reserve,
    // open}. The Save button passes its data-arg, which is none.
    function ciSaveRule(confirmed) {
      const agreed = confirmed && typeof confirmed === 'object' ? confirmed : {};
      const body = ciFormValues();
      if (agreed.reserve) body.confirm_reserve = true;
      if (agreed.open) body.confirm_open = true;
      const editing = ciState.editing;
      const req = editing
        ? apiMethod('PUT', '/api/ci/rules/' + encodeURIComponent(editing), body)
        : apiMethod('POST', '/api/ci/rules', body);
      req.then(d => {
        // Picking an executor nobody restricted reserves it for pipelines,
        // and taking the rule off the only entry of an executor's list opens
        // that executor to everyone (Task 20548): each said, and saved only
        // once confirmed.
        const them = d && (d.executors || []).length === 1 ? 'it' : 'them';
        if (d && d.code === 'executor_reservation_unconfirmed' && !agreed.reserve) {
          if (confirm(d.error + '.\n\nReserve ' + them + ' for this rule\u2019s pipelines?')) {
            ciSaveRule(Object.assign({}, agreed, {reserve: true}));
          }
          return;
        }
        if (d && d.code === 'executor_opening_unconfirmed' && !agreed.open) {
          if (confirm(d.error + '.\n\nOpen ' + them + ' to everyone who may use executors?')) {
            ciSaveRule(Object.assign({}, agreed, {open: true}));
          }
          return;
        }
        if (d && d.error) { toast(d.error, 'err'); return; }
        // An edit revokes the sessions the old text minted. Saying so is the
        // difference between a surprising 401 in a running pipeline and an
        // expected one.
        if (d && d.revoked_sessions) {
          toast('Rule saved — ' + d.revoked_sessions + ' live session(s) revoked', 'ok');
        } else {
          toast('Rule saved', 'ok');
        }
        ciCancelRule();
        loadCIRules();
        loadCISessions();
      }).catch(err => { if (!(err && /^[A-Za-z_]+$/.test(err.message || ''))) toast('Request failed', 'err'); });
    }

    function ciDeleteRule(i) {
      const r = ciState.rules[i];
      if (!r) return;
      let extra = r.live_sessions
        ? '\n\n' + r.live_sessions + ' live session(s) will be revoked immediately.' : '';
      // Its sandboxes stay reserved for it (Task 20548): closed to everyone
      // until their access lists change, rather than opened to everyone.
      if ((r.sandboxes || []).length) {
        extra += '\n\nThe executors it runs in stay reserved for it, and run nothing, until you change ' +
          'their access lists on the Executors tab.';
      }
      if (!confirm('Delete the rule "' + (r.name || r.id) + '"?' + extra)) return;
      apiMethod('DELETE', '/api/ci/rules/' + encodeURIComponent(r.id)).then(d => {
        if (d && d.error) { toast(d.error, 'err'); return; }
        toast('Rule deleted', 'ok');
        loadCIRules();
        loadCISessions();
      }).catch(() => toast('Request failed', 'err'));
    }

    function ciTestRule() {
      const body = ciFormValues();
      const out = document.getElementById('ciRuleTestResult');
      apiMethod('POST', '/api/ci/rules/test', body).then(d => {
        if (!out) return;
        if (d && d.error) { out.innerHTML = '<span style="color:var(--danger)">' + esc(d.error) + '</span>'; return; }
        if (!d.valid) {
          out.innerHTML = '<span style="color:var(--danger)">Will not save: ' + esc(d.error) + '</span>';
          return;
        }
        if (d.matched) {
          out.innerHTML = '<span style="color:var(--success)">Valid — admits the sample ' +
            'acme/tool pipeline (push to refs/heads/main, workflow "release", actor "dana").</span>';
          return;
        }
        out.innerHTML = '<span class="muted">Valid, but does not admit the sample pipeline' +
          (d.reason ? ': ' + esc(d.reason) : '.') +
          ' That is expected if your rule names a different repository.</span>';
      }).catch(() => { if (out) out.textContent = 'Request failed'; });
    }

    // ---------------------------------------------------------------------------
    // live sessions
    // ---------------------------------------------------------------------------

    function ciRenderSessions() {
      const body = document.getElementById('ciSessionsBody');
      const empty = document.getElementById('ciSessionsEmpty');
      if (!body) return;
      if (!ciState.sessions.length) {
        body.innerHTML = '';
        if (empty) { empty.style.display = ''; empty.textContent = 'No pipeline is federated right now.'; }
        return;
      }
      if (empty) empty.style.display = 'none';
      body.innerHTML = ciState.sessions.map((s, i) => {
        // The run URL is a claim the pipeline's token carries: a link only
        // over http(s), never a javascript: one (Task 20408).
        const who = /^https?:\/\//i.test(s.run_url || '')
          ? '<a href="' + esc(s.run_url) + '" target="_blank" rel="noopener">' + esc(s.repository || s.id) + '</a>'
          : esc(s.repository || s.id);
        const u = s.usage || {};
        const tokens = (u.input_tokens || 0) + (u.output_tokens || 0) +
                       (u.cache_read_input_tokens || 0) + (u.cache_creation_input_tokens || 0);
        return '<tr>' +
          '<td>' + who + '<div class="muted" style="font-size:11px">' +
            esc(s.ref || '') + ' ' + esc(s.workflow || '') + '</div></td>' +
          '<td style="font-size:11px">' + esc(s.rule_name || '') +
            (s.suspended ? ' <span class="badge" title="No hub process serves it right now; the next call from its job restores it">suspended</span>' : '') +
            '</td>' +
          '<td style="font-size:11px">' + (u.requests || 0) + ' req' +
            (u.denied ? ' <span class="badge failed">' + u.denied + ' denied</span>' : '') +
            '<br>' + tokens.toLocaleString() + ' tokens</td>' +
          '<td style="font-size:11px">' + (s.remaining_requests < 0 ? '∞' : s.remaining_requests) + ' left<br>' +
            'expires ' + esc(relTime(s.expires_at)) + '</td>' +
          '<td><button class="btn btn-sm btn-danger" data-ci-revoke="' + i + '">Revoke</button></td>' +
          '</tr>';
      }).join('');
      body.querySelectorAll('[data-ci-revoke]').forEach(btn => {
        btn.addEventListener('click', () => ciRevokeSession(+btn.getAttribute('data-ci-revoke')));
      });
    }

    function loadCISessions() {
      if (typeof canGlobal === 'function' && !canGlobal('secret.grant')) return Promise.resolve();
      return api('/api/ci/sessions').then(d => {
        if (!d || d.error) return;
        ciState.sessions = d.sessions || [];
        ciRenderSessions();
      }).catch(() => {});
    }

    function ciRevokeSession(i) {
      const s = ciState.sessions[i];
      if (!s) return;
      if (!confirm('Revoke this session? The pipeline stops being able to relay immediately.')) return;
      apiMethod('DELETE', '/api/ci/sessions/' + encodeURIComponent(s.id)).then(d => {
        if (d && d.error) { toast(d.error, 'err'); return; }
        toast('Session revoked', 'ok');
        loadCISessions();
      }).catch(() => toast('Request failed', 'err'));
    }

    // ---------------------------------------------------------------------------
    // exchanges
    // ---------------------------------------------------------------------------

    function ciRenderExchanges() {
      const body = document.getElementById('ciExchangesBody');
      const empty = document.getElementById('ciExchangesEmpty');
      if (!body) return;
      if (!ciState.exchanges.length) {
        body.innerHTML = '';
        if (empty) { empty.style.display = ''; empty.textContent = 'No pipeline has tried to federate yet.'; }
        return;
      }
      if (empty) empty.style.display = 'none';
      body.innerHTML = ciState.exchanges.map(e => {
        const verdict = e.accepted
          ? '<span class="badge complete">accepted</span>'
          : '<span class="badge failed">' + esc(e.reason || 'refused') + '</span>';
        const who = e.repository
          ? esc(e.repository) + (e.ref ? ' <span class="muted">' + esc(e.ref) + '</span>' : '')
          : '<em>unverified token</em>';
        return '<tr>' +
          '<td style="font-size:11px">' + esc(relTime(e.at)) + '</td>' +
          '<td>' + who + '</td>' +
          '<td>' + verdict + '</td>' +
          '<td style="font-size:11px">' + esc(e.rule_name || '') + '</td>' +
          '<td style="font-size:11px">' + esc(e.detail || '') + '</td>' +
          '</tr>';
      }).join('');
    }

    function loadCIExchanges() {
      if (typeof canGlobal === 'function' && !canGlobal('secret.grant')) return Promise.resolve();
      return api('/api/ci/exchanges').then(d => {
        if (!d || d.error) return;
        ciState.exchanges = d.exchanges || [];
        ciRenderExchanges();
      }).catch(() => {});
    }

    // ---------------------------------------------------------------------------
    // runs in sandboxes (Task 20548)
    // ---------------------------------------------------------------------------

    function ciRenderRuns() {
      const body = document.getElementById('ciRunsBody');
      const empty = document.getElementById('ciRunsEmpty');
      if (!body) return;
      if (!ciState.runs.length) {
        body.innerHTML = '';
        if (empty) {
          empty.style.display = '';
          empty.textContent = 'No pipeline has handed the hub a task yet.';
        }
        return;
      }
      if (empty) empty.style.display = 'none';
      body.innerHTML = ciState.runs.map(run => {
        // The run URL is a claim the pipeline's token carries: a link only
        // over http(s), never a javascript: one (Task 20408).
        const who = /^https?:\/\//i.test(run.run_url || '')
          ? '<a href="' + esc(run.run_url) + '" target="_blank" rel="noopener">' + esc(run.pipeline || run.rule_id) + '</a>'
          : esc(run.pipeline || run.rule_id);
        const cls = {started: 'complete', handed: 'complete', joined: 'running', held: 'pending'}[run.decision] ||
          (run.decision ? 'failed' : 'unknown');
        return '<tr>' +
          '<td style="font-size:11px">' + esc(relTime(run.created_at)) + '</td>' +
          '<td>' + who + '<div class="muted" style="font-size:11px">' + esc(run.rule_name || '') + '</div></td>' +
          '<td style="font-size:11px">' + esc(run.project || '') + ' #' + esc(String(run.task_id || '')) + '</td>' +
          '<td><span class="badge ' + cls + '">' + esc(run.decision || 'deciding') + '</span>' +
            (run.executor_id ? ' <span class="muted" style="font-size:11px">' + esc(run.executor_id) + '</span>' : '') +
            (run.reason ? '<div class="muted" style="font-size:11px">' + esc(run.reason) + '</div>' : '') + '</td>' +
          '</tr>';
      }).join('');
    }

    function loadCIRuns() {
      if (typeof canGlobal === 'function' && !canGlobal('secret.grant')) return Promise.resolve();
      return api('/api/ci/pipeline-runs').then(d => {
        if (!d || d.error) return;
        ciState.runs = d.runs || [];
        ciRenderRuns();
      }).catch(() => {});
    }

    // loadCIPanel is the single entry point the Settings tab calls.
    function loadCIPanel() {
      if (typeof canGlobal === 'function' && !canGlobal('secret.grant')) {
        const panel = document.getElementById('ciPanel');
        if (panel) panel.style.display = 'none';
        return Promise.resolve();
      }
      return Promise.all([
        loadCISettings(),
        loadCIRules(),
        loadCISessions(),
        loadCIExchanges(),
        loadCIRuns(),
      ]);
    }

    // loadUSBSettings lists, in the Settings tab, the USB hardware every enrolled
    // device reported (Task 20345). Expose opens that device's virtual-executor
    // dialog, where a sandbox is given the device. The index is into the same
    // /api/executors list the Executors panel renders, in the same order.
    function loadUSBSettings() {
      const el = document.getElementById('usbList');
      if (!el) return;
      api('/api/executors').then(d => {
        const rows = [];
        ((d && d.executors) || []).forEach((ex, i) => ((ex.agent_capabilities || {}).usb_devices || [])
          .filter(u => u.class !== '09').forEach(u => rows.push('<div class="exec-chips"><span class="exec-chip">'
            + esc(ex.name || ex.id) + '</span>' + esc(((u.manufacturer || '') + ' ' + (u.product || '')).trim())
            + ' <code>' + esc(u.vendor_id + ':' + u.product_id) + '</code>' + esc(u.serial ? ' serial ' + u.serial : '')
            + ' <button class="btn" style="padding:2px 8px;font-size:11px" data-act="exposeUSBDevice" data-arg="' + i + '">Expose…</button></div>')));
        el.innerHTML = rows.join('') || '<span class="form-hint">No enrolled device reported USB hardware.</span>';
      }).catch(() => { el.textContent = ''; });
    }

    function exposeUSBDevice(i) {
      window.switchTab('executors');
      window.loadExecutors().then(() => window.panelAct('execadmin', 'openExecutorVirtual', +i));
    }


    // ── Display-glasses link (Task 20194) ───────────────────────────────────────
    //
    // The panel is deliberately small: three buttons and one field, because the
    // interesting part of this feature is what the backend refuses to let the link
    // do, not what the UI does with it.
    //
    // One rule shapes every function here — the URL is returned exactly once, by
    // the mint call, and is not recoverable afterwards. So `_glassesURL` is the
    // only copy that exists, it is never written to localStorage (which would put
    // a live credential somewhere a later XSS could read at leisure), and the
    // status line after a reload can report that a link *exists* without being
    // able to show it.
    //
    // Plain paths rather than pUrl(): a link is a property of the user, not of the
    // selected project, so a ?project_idx here would imply a scope the backend
    // does not have.

    let _glassesURL = '';

    function loadGlassesLink() {
      return api('/api/glasses/link').then(d => {
        _glassesRender((d && d.link) || {});
        return d;
      }).catch(err => {
        const el = document.getElementById('glassesStatus');
        if (el) el.textContent = 'Could not read link status: ' + (err && err.message ? err.message : err);
      });
    }

    function _glassesRender(link) {
      const status = document.getElementById('glassesStatus');
      const gen    = document.getElementById('glassesGenBtn');
      const revoke = document.getElementById('glassesRevokeBtn');
      const copy   = document.getElementById('glassesCopyBtn');
      if (!status) return;

      // Only offer Copy while this page still holds the plaintext. After a reload
      // the button would have nothing to put on the clipboard, and a button that
      // silently copies an empty string is worse than one that is not there.
      if (copy) copy.style.display = _glassesURL ? '' : 'none';

      if (!link.exists) {
        status.innerHTML = 'No link yet. Generating one issues a credential that expires in 30 days.' +
          (link.per_user ? '' : ' <em>This hub has no sign-on configured, so the link belongs to the deployment rather than to an individual user.</em>');
        if (gen) gen.textContent = 'Generate link';
        if (revoke) revoke.style.display = 'none';
        return;
      }

      // Say which kind of link this is. can_add_tasks is read off the stored token,
      // so a link minted before dictation existed still reads as read-only.
      const kind = link.can_add_tasks ? 'can add tasks by voice' : 'read-only';
      const expires = link.expires_at ? new Date(link.expires_at) : null;
      const used    = link.last_used_at ? new Date(link.last_used_at) : null;
      let html = 'Active link <code>' + esc(link.prefix || '') + '</code> · ' + kind;
      if (link.owner) html += ' · for ' + esc(link.owner);
      if (expires)    html += ' · expires ' + expires.toLocaleDateString();
      html += used ? ' · last used ' + relTime(used) : ' · never used';
      html += '<br><span style="color:var(--muted)">The URL itself cannot be shown again — cloop stores only a hash. ' +
              'Generating a new link revokes this one.</span>';
      status.innerHTML = html;
      if (gen) gen.textContent = 'Regenerate link';
      if (revoke) revoke.style.display = '';
    }

    function generateGlassesLink() {
      // Confirm only when replacing: rotation silently breaks a pair of glasses
      // that is already working, and the wearer is usually not the person at the
      // dashboard.
      const existing = document.getElementById('glassesRevokeBtn');
      if (existing && existing.style.display !== 'none' &&
          !confirm('Generate a new link?\n\nThe link currently on your glasses stops working immediately.')) {
        return;
      }
      const btn = document.getElementById('glassesGenBtn');
      if (btn) { btn.disabled = true; btn.textContent = 'Generating…'; }

      const ro = document.getElementById('glassesReadOnly');
      apiMethod('POST', '/api/glasses/link', { read_only: !!(ro && ro.checked) }).then(ok).then(d => {
        _glassesURL = (d && d.url) || '';
        const box = document.getElementById('glassesUrlBox');
        const url = document.getElementById('glassesUrl');
        const warn = document.getElementById('glassesWarning');
        if (url) url.value = _glassesURL;
        if (warn) warn.textContent = (d && d.warning) || '';
        if (box) box.style.display = '';
        _glassesRender((d && d.link) || {});
        if (url) { try { url.select(); } catch (e) {} }
        toast('Link generated — copy it now', 'ok');
      }).catch(err => {
        toast('Could not generate link: ' + (err && err.message ? err.message : err), 'err');
      }).finally(() => {
        if (btn) btn.disabled = false;
        loadGlassesLink();
      });
    }

    function copyGlassesLink() {
      if (!_glassesURL) { toast('The link is only available right after generating it', 'err'); return; }
      const done = () => toast('Link copied', 'ok');
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(_glassesURL).then(done).catch(() => _glassesCopyFallback(done));
        return;
      }
      _glassesCopyFallback(done);
    }

    // execCommand('copy') is deprecated but is the only path that works without a
    // secure context, which a hub reached over plain HTTP on a LAN is not.
    function _glassesCopyFallback(done) {
      const url = document.getElementById('glassesUrl');
      if (!url) return;
      url.select();
      try { document.execCommand('copy'); done(); }
      catch (e) { toast('Copy failed — select the field and copy manually', 'err'); }
    }

    function revokeGlassesLink() {
      if (!confirm('Revoke your display-glasses link?\n\nThe app on your glasses stops working immediately.')) return;
      apiMethod('DELETE', '/api/glasses/link').then(ok).then(() => {
        _glassesURL = '';
        const box = document.getElementById('glassesUrlBox');
        if (box) box.style.display = 'none';
        toast('Link revoked', 'ok');
        loadGlassesLink();
      }).catch(err => {
        toast('Could not revoke link: ' + (err && err.message ? err.message : err), 'err');
      });
    }

    // ── Provisioning (SCIM) (Task 20415) ─────────────────────────────────────────
    //
    // The credential an identity provider presents to /scim/v2 — minted, rotated
    // and revoked here as with `cloop hub scim credential` — what the directory
    // holds, and the legal holds an automatic offboarding honours. The secret is
    // in the mint and rotate responses and nowhere else; the page keeps it only
    // as long as the input that shows it.

    function loadSCIM() {
      const panel = document.getElementById('scimPanel');
      if (typeof canGlobal === 'function' && !canGlobal('user.manage')) {
        if (panel) panel.style.display = 'none';
        return Promise.resolve();
      }
      return api('/api/scim').then(d => { if (d && !d.error) renderSCIM(d); }).catch(() => {});
    }

    function renderSCIM(d) {
      const body = document.getElementById('scimBody');
      const badge = document.getElementById('scimStatus');
      const holds = document.getElementById('scimHolds');
      if (!body) return;
      const live = (d.credentials || []).filter(c => !c.revoked_at);
      if (badge) {
        const cls = !d.enabled ? 'unknown' : live.length ? 'complete' : 'pending';
        badge.innerHTML = '<span class="badge ' + cls + '" style="font-size:10px">' +
          (!d.enabled ? 'needs sign-on' : live.length ? 'on' : 'no credential') + '</span>';
      }
      const when = t => t ? esc(new Date(t).toLocaleString()) : 'never';
      let html = '';
      if (!d.enabled) {
        html += '<p>This hub serves SCIM only with single sign-on on: it matches provisioned users to the ' +
          'identities that sign in.</p>';
      }
      html += '<div>Endpoint <code>' + esc(d.endpoint || '') + '</code> &middot; match claim <code>' +
        esc(d.match_claim || 'email') + '</code> &middot; ' +
        (d.offboard_after_days ? 'full offboarding after ' + d.offboard_after_days + ' day(s) suspended' +
          (d.pending_offboards ? ' (' + d.pending_offboards + ' due)' : '')
          : 'suspended users are offboarded only when the provider deletes them') +
        ' &middot; ' + esc(String(d.rate_limit_per_minute || 0)) + ' requests/min per credential</div>';
      const st = d.directory;
      if (st) {
        html += '<div style="margin-top:6px">' + st.users + ' user(s): ' + st.active + ' active, ' + st.inactive +
          ' suspended &middot; ' + st.groups + ' group(s)' +
          (st.ambiguous ? ' &middot; <strong class="du-warn">' + st.ambiguous + ' ambiguous</strong>' : '') +
          (st.unmatchable ? ' &middot; ' + st.unmatchable + ' with no ' + esc(d.match_claim || 'email') : '') +
          '</div>';
      }
      const rows = (d.credentials || []).map(c => {
        const state = c.revoked_at ? 'revoked ' + when(c.revoked_at) + ' by ' + esc(c.revoked_by || '')
          : c.previous_valid_until ? 'live; the previous secret works until ' + when(c.previous_valid_until)
          : 'live';
        const acts = c.revoked_at ? '' :
          '<button class="btn" data-act="scimRotate" data-arg="' + esc(c.id) + '">Rotate</button> ' +
          '<button class="btn danger" data-act="scimRevoke" data-arg="' + esc(c.id) + '">Revoke</button>';
        return '<tr><td><strong>' + esc(c.name) + '</strong><br><code>' + esc(c.prefix) + '</code></td><td>' +
          when(c.created_at) + '</td><td>' + when(c.last_used_at) + '</td><td>' + state + '</td><td>' + acts +
          '</td></tr>';
      }).join('');
      html += rows ? '<div class="table-scroll" style="overflow-x:auto">' +
        '<table class="data-table" style="margin-top:8px;width:100%"><thead><tr><th>Credential</th>' +
        '<th>Created</th><th>Last used</th><th>State</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>'
        : '<p style="margin-top:8px">No credential yet. Mint one and give it to the identity provider as its ' +
          'secret token, with the endpoint above as its tenant URL.</p>';
      body.innerHTML = html;
      if (holds) {
        const hs = d.holds || [];
        holds.innerHTML = hs.length ? hs.map(x => '<div style="display:flex;gap:8px;align-items:center;' +
          'flex-wrap:wrap;margin:4px 0"><code>' + esc(x.identity) + '</code><span>' + esc(x.reason) +
          '</span><span style="color:var(--muted)">placed ' + when(x.placed_at) + ' by ' + esc(x.placed_by || '') +
          '</span><button class="btn" data-act="holdRelease" data-arg="' + esc(x.identity) +
          '">Release</button></div>').join('') : 'No legal holds.';
      }
    }

    function _scimShowToken(d, verb) {
      const box = document.getElementById('scimTokenBox');
      const input = document.getElementById('scimToken');
      if (box && input && d && d.token) {
        input.value = d.token;
        box.style.display = '';
        input.focus();
        input.select();
      }
      toast(verb + ' — copy the secret now, it is not shown again', 'ok');
    }

    function scimMint() {
      const name = ((document.getElementById('scimCredName') || {}).value || '').trim();
      if (!name) { toast('Name the credential after the identity provider, e.g. entra', 'err'); return; }
      apiMethod('POST', '/api/scim/credentials', {name: name}).then(ok).then(d => {
        const n = document.getElementById('scimCredName');
        if (n) n.value = '';
        _scimShowToken(d, 'Credential ' + name + ' minted');
        loadSCIM();
      }).catch(err => toast('Mint failed: ' + ((err && err.message) || err), 'err'));
    }

    function scimRotate(id) {
      const raw = prompt('Keep accepting the old secret for how many minutes while you paste the new one ' +
        'into the identity provider? (0 ends it now, at most 10080)', '60');
      if (raw === null) return;
      const grace = parseInt(raw, 10);
      if (!(grace >= 0 && grace <= 10080)) { toast('Enter a number of minutes between 0 and 10080', 'err'); return; }
      const reason = prompt('Why is it rotated? (recorded in the audit trail)', 'scheduled rotation');
      if (!reason || reason.trim().length < 4) { toast('Say why: the rotation is recorded', 'err'); return; }
      apiMethod('POST', '/api/scim/credentials/' + encodeURIComponent(id) + '/rotate',
        {grace_minutes: grace, reason: reason.trim()}).then(ok).then(d => {
        _scimShowToken(d, 'Credential rotated');
        loadSCIM();
      }).catch(err => toast('Rotate failed: ' + ((err && err.message) || err), 'err'));
    }

    function scimRevoke(id) {
      const reason = prompt('Revoke this SCIM credential? The identity provider\'s provisioning fails until it ' +
        'is given a new one. Why? (recorded in the audit trail)');
      if (!reason || reason.trim().length < 4) return;
      apiMethod('POST', '/api/scim/credentials/' + encodeURIComponent(id) + '/revoke',
        {reason: reason.trim()}).then(ok).then(() => {
        toast('Credential revoked', 'ok');
        loadSCIM();
      }).catch(err => toast('Revoke failed: ' + ((err && err.message) || err), 'err'));
    }

    function holdPlace() {
      const who = ((document.getElementById('holdIdentity') || {}).value || '').trim();
      const why = ((document.getElementById('holdReason') || {}).value || '').trim();
      if (!who || why.length < 4) { toast('Name the identity and the matter the hold is for', 'err'); return; }
      apiMethod('POST', '/api/users/holds', {identity: who, reason: why}).then(ok).then(d => {
        ['holdIdentity', 'holdReason'].forEach(id => { const el = document.getElementById(id); if (el) el.value = ''; });
        toast('Legal hold placed on ' + d.identity, 'ok');
        loadSCIM();
      }).catch(err => toast('Hold failed: ' + ((err && err.message) || err), 'err'));
    }

    function holdRelease(identity) {
      const reason = prompt('Release the legal hold on ' + identity + '? Why? (recorded in the audit trail)');
      if (!reason || reason.trim().length < 4) return;
      apiMethod('POST', '/api/users/holds/release', {identity: identity, reason: reason.trim()}).then(ok).then(() => {
        toast('Legal hold released', 'ok');
        loadSCIM();
      }).catch(err => toast('Release failed: ' + ((err && err.message) || err), 'err'));
    }

    // ── Static admin token (Task 20406) ──────────────────────────────────────────
    //
    // Whether this hub still accepts --token / CLOOP_UI_TOKEN, its fingerprint and
    // last use, and the button that retires it on every member without a restart.
    // The verdicts — accepted, retired, strands — are the hub's; nothing is worked
    // out here.

    function loadStaticToken() {
      const panel = document.getElementById('staticTokenPanel');
      if (typeof canGlobal === 'function' && !canGlobal('token.admin')) {
        if (panel) panel.style.display = 'none';
        return Promise.resolve();
      }
      return api('/api/static-token').then(d => { if (d && !d.error) renderStaticToken(d); }).catch(() => {});
    }

    function renderStaticToken(d) {
      const body = document.getElementById('staticTokenBody');
      const badge = document.getElementById('staticTokenBadge');
      const actions = document.getElementById('staticTokenActions');
      if (!body || !badge || !actions) return;
      const cls = {accepted: 'failed', retired: 'complete'}[d.status] || 'unknown';
      badge.innerHTML = '<span class="badge ' + cls + '" style="font-size:10px">' + esc(d.status || 'none') + '</span>';
      actions.style.display = d.status === 'accepted' ? 'flex' : 'none';
      if (!d.configured) {
        body.textContent = 'This hub has no static token: API tokens and single sign-on are how it is reached.';
        return;
      }
      const when = t => esc(new Date(t).toLocaleString());
      let html = 'Fingerprint <code>' + esc(d.fingerprint || '') + '</code> &middot; ' + (d.last_used_at
        ? 'last used ' + when(d.last_used_at) + (d.last_used_ip ? ' from ' + esc(d.last_used_ip) : '')
        : 'never used');
      if (d.retired) {
        html += '<br>Retired ' + when(d.retired.at) + ' by ' + esc(d.retired.by) +
          (d.retired.reason ? ': ' + esc(d.retired.reason) : '') +
          '. Every hub member refuses it; a new value deployed in its place is accepted.';
        if (d.refused) {
          html += '<br>Refused ' + esc(String(d.refused.count)) + ' time(s) since, last ' + when(d.refused.last_at) +
            (d.refused.last_ip ? ' from ' + esc(d.refused.last_ip) : '') + '.';
        }
      } else if (d.status === 'accepted') {
        html += '<br>A request presenting it is an administrator outside RBAC, and it never expires. ' +
          (d.sso ? 'Retire it once single sign-on works.' : 'Mint an admin API token, then retire it.');
        if (d.strands) {
          html += '<br><strong>Nothing else can administer this hub</strong>: no single sign-on and no admin ' +
            'API token. Retiring it anyway locks every browser out until someone at the hub runs ' +
            '<code>cloop hub token create --role admin</code>.';
        }
        if (d.self) html += '<br>This page is signed in with it: retiring it ends this page\'s access.';
      } else if (d.status === 'unknown') {
        html += '<br>Whether it is retired could not be read; it is refused until it can be.';
      }
      body.innerHTML = html;
    }

    function retireStaticToken(force) {
      const input = document.getElementById('staticTokenReason');
      const reason = ((input && input.value) || '').trim();
      if (reason.length < 4) { toast('Say why: the retirement is recorded in the audit trail', 'err'); return; }
      if (force !== true && !confirm('Retire the static admin token?\n\nEvery hub member refuses it at once, and ' +
        'the dashboards and sandbox terminals it opened close. Only deploying a new value issues another.')) return;
      apiMethod('POST', '/api/static-token/retire', {reason: reason, force: force === true}).then(d => {
        if (d && d.error) {
          if (force !== true && /no way in/.test(d.error) && confirm(d.error + '\n\nRetire it anyway?')) {
            retireStaticToken(true);
            return;
          }
          toast(d.error, 'err');
          return;
        }
        if (input) input.value = '';
        toast(d && d.retired ? 'Static token retired on every hub member' : 'It was already retired', 'ok');
        if (d && d.token) renderStaticToken(d.token);
      }).catch(err => toast('Retire failed: ' + ((err && err.message) || err), 'err'));
    }

    // loadHubHealth draws Settings → Hub health (Task 20434), whose panel is
    // a deferred script of its own: an administrator's Settings is the only
    // place it is ever drawn.
    function loadHubHealth() {
      // Not before /api/me has said: canGlobal assumes everything until it
      // has, and a viewer's page must not ask for what it would be refused.
      // The header's indicator draws the section once it knows.
      if (!h.known() || !canGlobal('config.write')) return;
      h.panel('hubhealth').then(p => p.load()).catch(() => {
        const b = document.getElementById('hubHealthBody');
        if (b) b.textContent = 'The Hub health panel did not load. Open Settings again to retry.';
      });
    }

    // loadKnowledgeSources draws Settings → Knowledge sources (Task 20473),
    // a deferred script of its own, for someone who may connect sources. A
    // page that opened on Settings may not have heard from /api/me yet, so it
    // looks again for a little while rather than draw for the wrong person.
    function loadKnowledgeSources(tries) {
      if (!h.known()) {
        if ((tries || 0) < 40 && h.tab() === 'settings') setTimeout(() => loadKnowledgeSources((tries || 0) + 1), 250);
        return;
      }
      if (!canGlobal('secret.own')) return;
      h.panel('ksources').then(p => p.load()).catch(() => {
        const b = document.getElementById('ksBody');
        if (b) b.textContent = 'The Knowledge sources panel did not load. Open Settings again to retry.';
      });
    }

    // loadCustomer draws Settings → Customer (Task 20523): a customer's own
    // people, teams and invitations, for its customer.admin people and the
    // hub's administrators. The section's script, deferred/customers.js, is
    // fetched only for somebody who keeps a customer; everyone else's Settings
    // asks for the list and shows nothing. The page names the script in no
    // <meta>: its URL is filled in here by the hub (static.go), and the
    // <meta> the loader looks for is added when it is first wanted.
    const CUSTOMERS_SRC = '{{asset:customers.js}}';
    function loadCustomer() {
      const sec = document.getElementById('customerSection');
      if (!sec || !h.oidc()) return Promise.resolve();
      return api('/api/customers').then(d => {
        const list = ((d && d.customers) || []).filter(c => d.manage || (c.my_role === 'customer.admin' && c.status === 'active'));
        sec.style.display = list.length ? '' : 'none';
        if (!list.length) return;
        if (!document.querySelector('meta[name="cloop-customers-src"]')) {
          const m = document.createElement('meta');
          m.setAttribute('name', 'cloop-customers-src');
          m.setAttribute('content', CUSTOMERS_SRC);
          document.head.appendChild(m);
        }
        return h.panel('customers').then(p => p.load(list, !!d.manage));
      }).catch(() => {
        const b = document.getElementById('customerBody');
        if (b) b.textContent = 'The Customer section did not load. Open Settings again to retry.';
      });
    }

    // ── Teams (Task 20478) ──────────────────────────────────────────────────────
    // Named groups of people a project can be shared with. Administrators keep
    // them (user.manage): who is on a team decides who reaches every project
    // shared with it. A project's Members card offers them; this is where they
    // are made, linked to an identity-provider or provisioned group, given
    // people, and deleted.
    const teamsState = {view: null};

    function _teamsNote(text, bad) {
      const el = document.getElementById('teamsNote');
      if (el) { el.textContent = text || ''; el.style.color = bad ? 'var(--red)' : 'var(--muted)'; }
    }

    function loadTeams() {
      if (!canGlobal('user.manage')) return Promise.resolve();
      return api('/api/teams').then(ok).then(_teamsRender)
        .catch(err => _teamsNote('Could not read the teams: ' + ((err && err.message) || err), true));
    }

    function _teamFollows(t) {
      const parts = [];
      if (t.idp_group) parts.push('everyone whose sign-in carries the group ' + t.idp_group);
      if (t.scim_group) parts.push('everyone provisioned into ' + t.scim_group);
      return parts.join(', and ');
    }

    function _teamsRender(d) {
      teamsState.view = d;
      const teams = Array.isArray(d.teams) ? d.teams : [];
      const own = teams.filter(t => !t.builtin);
      const badge = document.getElementById('teamsBadge');
      if (badge) {
        badge.textContent = own.length ? own.length + ' team' + (own.length === 1 ? '' : 's') : 'none';
        badge.className = 'badge ' + (own.length ? 'running' : 'unknown');
      }
      const scim = document.getElementById('teamSCIMGroupRow');
      if (scim) scim.style.display = d.directory ? '' : 'none';
      const list = document.getElementById('teamsList');
      if (!list) return;
      list.innerHTML = teams.map(t => {
        const slug = esc(t.slug);
        const projects = (t.projects || []).map(p => esc(p.name) + ' <span class="sec-count">' + esc(p.role) + '</span>').join(', ');
        const follows = _teamFollows(t);
        let body = '';
        if (t.builtin) {
          body = '<div style="font-size:12px;color:var(--muted)">Every identity that can sign in to this hub. Built in.</div>';
        } else {
          const people = (t.members || []).map(m => '<span class="feat-opt" style="display:inline-flex;gap:4px;align-items:center">' +
            esc(m.identity) + '<button class="btn" style="padding:0 6px;font-size:11px" data-act="teamRemoveMember" data-team="' + slug +
            '" data-identity="' + esc(m.identity) + '" title="Take ' + esc(m.identity) + ' off the team">&times;</button></span>').join(' ');
          body =
            (t.description ? '<div style="font-size:12px;margin-bottom:6px">' + esc(t.description) + '</div>' : '') +
            (follows ? '<div style="font-size:12px;color:var(--muted);margin-bottom:6px">Also on it: ' + esc(follows) + '.</div>' : '') +
            '<div style="font-size:12px;margin-bottom:6px">By name: ' + (people || '<span class="sec-count">nobody</span>') + '</div>' +
            '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">' +
              '<input class="form-input" data-team-add="' + slug + '" data-enter="teamAddMember" data-arg="' + slug +
                '" placeholder="Email, or sub:&lt;subject&gt;" autocomplete="off" spellcheck="false" style="flex:1;min-width:180px" aria-label="Person to add to ' + slug + '">' +
              '<button class="btn" data-act="teamAddMember" data-arg="' + slug + '">Add</button>' +
              '<button class="btn" data-act="teamEdit" data-arg="' + slug + '">Edit</button>' +
              '<button class="btn danger" data-act="teamDelete" data-arg="' + slug + '">Delete</button>' +
            '</div>';
        }
        return '<div class="feat-row" data-team-row="' + slug + '" style="display:block;padding:10px 0;border-bottom:1px solid var(--border)">' +
          '<div style="font-weight:600;margin-bottom:4px">' + esc(t.name || t.slug) +
            (t.builtin ? '' : ' <span class="sec-count">' + slug + '</span>') + '</div>' + body +
          '<div style="font-size:12px;color:var(--muted);margin-top:6px">Shared with: ' + (projects || 'no project') + '</div>' +
          '</div>';
      }).join('');
    }

    function _teamFields() {
      const val = id => ((document.getElementById(id) || {}).value || '').trim();
      return {slug: val('teamSlug').toLowerCase(), name: val('teamName'), description: val('teamDescription'),
        idp_group: val('teamIdPGroup'), scim_group: val('teamSCIMGroup')};
    }

    function teamCreate() {
      const f = _teamFields();
      if (!f.slug) { _teamsNote('Give the team a slug: lowercase letters, digits, "-", "_" and ".".', true); return; }
      return api('/api/teams', f).then(ok).then(t => {
        ['teamSlug', 'teamName', 'teamDescription', 'teamIdPGroup', 'teamSCIMGroup'].forEach(id => {
          const el = document.getElementById(id); if (el) el.value = '';
        });
        _teamsNote('');
        toast('Team ' + t.slug + ' created', 'ok');
        return loadTeams();
      }).catch(err => _teamsNote('Could not create the team: ' + ((err && err.message) || err), true));
    }

    function _team(slug) {
      return ((teamsState.view && teamsState.view.teams) || []).filter(t => t.slug === slug)[0];
    }

    function teamEdit(slug) {
      const t = _team(slug);
      if (!t) return;
      const name = prompt('Name of ' + slug, t.name || slug);
      if (name === null) return;
      const idp = prompt('Identity-provider group whose members are on ' + slug + ' (empty for none)', t.idp_group || '');
      if (idp === null) return;
      const body = {name: name, idp_group: idp};
      if (teamsState.view && teamsState.view.directory) {
        const scim = prompt('Provisioned (SCIM) group whose members are on ' + slug + ' (empty for none)', t.scim_group || '');
        if (scim === null) return;
        body.scim_group = scim;
      }
      return apiMethod('PATCH', '/api/teams/' + encodeURIComponent(slug), body).then(ok).then(() => {
        toast('Team ' + slug + ' saved', 'ok');
        return loadTeams();
      }).catch(err => _teamsNote('Could not save ' + slug + ': ' + ((err && err.message) || err), true));
    }

    function teamDelete(slug) {
      const t = _team(slug);
      const n = t && t.projects ? t.projects.length : 0;
      if (!confirm('Delete the team ' + slug + '? ' + (n ? 'It is shared with ' + n + ' project' + (n === 1 ? '' : 's') +
          ', and those shares end at once.' : 'No project is shared with it.'))) return;
      return apiMethod('DELETE', '/api/teams/' + encodeURIComponent(slug)).then(ok).then(() => {
        toast('Team ' + slug + ' deleted', 'ok');
        return loadTeams();
      }).catch(err => _teamsNote('Could not delete ' + slug + ': ' + ((err && err.message) || err), true));
    }

    function teamAddMember(slug) {
      const input = document.querySelector('[data-team-add="' + slug + '"]');
      const identity = ((input && input.value) || '').trim();
      if (!identity) { _teamsNote('Enter the email, or sub:<subject>, of the person to add to ' + slug + '.', true); return; }
      return api('/api/teams/' + encodeURIComponent(slug) + '/members', {identity}).then(ok).then(m => {
        toast('Added ' + (m.identity || identity) + ' to ' + slug, 'ok');
        _teamsNote('');
        return loadTeams();
      }).catch(err => _teamsNote('Could not add ' + identity + ': ' + ((err && err.message) || err), true));
    }

    function teamRemoveMember() {
      const slug = this.dataset.team, identity = this.dataset.identity;
      if (!slug || !identity) return;
      if (!confirm('Take ' + identity + ' off ' + slug + '? They lose every project they reach only through it, at once.')) return;
      return apiMethod('DELETE', '/api/teams/' + encodeURIComponent(slug) + '/members?identity=' + encodeURIComponent(identity))
        .then(ok).then(() => { toast('Removed ' + identity + ' from ' + slug, 'ok'); return loadTeams(); })
        .catch(err => _teamsNote('Could not remove ' + identity + ': ' + ((err && err.message) || err), true));
    }

    // open runs on every visit to the tab, as switchTab's list used to.
    function open() {
      loadHubHealth();
      loadKnowledgeSources();
      loadConfig(); loadSTTSettings(); loadOIDCSettings(); loadSCIM(); loadTeams(); loadCustomer(); loadStaticToken(); loadTelemetryPolicy();
      loadNotifications();
      loadCIPanel();
      loadGitHubApps(); loadUSBSettings(); loadGlassesLink();
      window.loadHiddenProjects(); window.loadBuildInfo();
    }

    return h.mount({
      open, saveConfigField, saveAnthropicCfg, saveOpenAICfg, saveOllamaCfg, saveSTTCfg,
      clearSTTCfg, confirmReset, saveProvider, saveCCModel, saveCopilotModel, saveOpenRouterModel, pickOpenRouterModel, loadOIDCSettings, oidcAddMapping,
      saveOIDCSettings, oidcClearSecret, oidcTestIssuer, oidcEnforce, loadSCIM, scimMint, scimRotate, scimRevoke,
      holdPlace, holdRelease, loadTeams, teamCreate, teamEdit, teamDelete, teamAddMember, teamRemoveMember,
      loadStaticToken, retireStaticToken,
      loadTelemetryPolicy, loadNotifications, notifyAdd, notifyEdit, notifyRemove, notifyTest, saveNotifyDashboard,
      onTelemetryPolicyToggle, saveTelemetryPolicy, ghAppDiscover, ghAppSaveInstallation,
      loadGitHubApps, loadCISettings, saveCISettings, copyCISnippet, copyCIRunsSnippet, loadCIRules, ciNewRule,
      ciCancelRule, ciSaveRule, ciTestRule, loadCISessions, loadCIExchanges, loadCIRuns, loadCIPanel,
      loadUSBSettings, exposeUSBDevice, loadGlassesLink, generateGlassesLink, copyGlassesLink,
      revokeGlassesLink
    }, 'settings', `
      <div class="section">
        <div class="section-title">Configuration</div>

        <div class="settings-section" id="hubHealthSection" data-global-perm="config.write" data-perm-hide>
          <h3>Hub health <span id="hubHealthStatus"></span></h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">
            What <code>cloop hub doctor</code> checks, run by this hub on itself against the configuration it
            runs under: identity, transport, the sealing key, authorization, image trust, executors, the git
            proxy and the Kubernetes monitor, egress, storage, the audit trail and admission. A report is at
            most a minute old, and is made again once the configuration changes.
          </p>
          <div id="hubHealthBody"></div>
        </div>

        <div class="settings-section" id="ksSection" data-global-perm="secret.own" data-perm-hide>
          <h3>Knowledge sources</h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">
            Confluence spaces and Jira projects the hub indexes for the projects they are bound to: the organisation’s,
            which administrators connect with a shared credential, and your own, which read with yours. A project’s
            Knowledge tab binds them; each sync’s progress shows here as it happens.
          </p>
          <div id="ksBody"></div>
        </div>

        <div class="proj-only">
        <div class="settings-section">
          <h3>Default Provider</h3>
          <div class="form-group">
            <label class="form-label">Active provider</label>
            <select class="form-select" id="cfgProvider">
              <option value="claudecode">claudecode</option>
              <option value="copilot">copilot</option>
              <option value="anthropic">anthropic</option>
              <option value="openai">openai</option>
              <option value="openrouter">openrouter</option>
              <option value="ollama">ollama</option>
            </select>
          </div>
          <button class="btn" data-act="saveProvider">Save Provider</button>
        </div>

        <div class="settings-section">
          <h3>ClaudeCode</h3>
          <div class="form-group">
            <label class="form-label">Model</label>
            <input class="form-input" id="cfgCCModel" placeholder="e.g. claude-opus-4-6">
          </div>
          <button class="btn settings-save" data-act="saveCCModel">Save</button>
        </div>

        <div class="settings-section">
          <h3>GitHub Copilot</h3>
          <div class="form-group">
            <label class="form-label">Model</label>
            <input class="form-input" id="cfgCopilotModel" placeholder="e.g. auto, gpt-5.4, claude-sonnet-4.5">
          </div>
          <p class="form-hint">Runs the <code>copilot</code> CLI under its own sign-in (<code>copilot login</code>, or <code>COPILOT_GITHUB_TOKEN</code>). Empty uses the CLI's own default.</p>
          <button class="btn settings-save" data-act="saveCopilotModel">Save</button>
        </div>

        <div class="settings-section">
          <h3>OpenRouter</h3>
          <div class="form-group">
            <label class="form-label" for="cfgOpenRouterModel">Model</label>
            <input class="form-input" id="cfgOpenRouterModel" maxlength="200" placeholder="e.g. anthropic/claude-opus-5.5"
                   data-act="pickOpenRouterModel" data-input="pickOpenRouterModel">
          </div>
          <p class="form-hint">The model OpenRouter runs use when a project names none, by its slug, such as
            <code>anthropic/claude-opus-5.5</code>. Search OpenRouter&rsquo;s models, or type a slug. The key is yours,
            not the project&rsquo;s: add it on the Secrets tab.</p>
          <button class="btn settings-save" data-act="saveOpenRouterModel">Save</button>
        </div>

        <div class="settings-section">
          <h3>Anthropic <span id="anthropicKeyStatus"></span></h3>
          <div class="form-group">
            <label class="form-label">API Key (leave blank to keep existing)</label>
            <input class="form-input" id="cfgAnthropicKey" type="password" placeholder="sk-ant-...">
          </div>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label">Model</label>
              <input class="form-input" id="cfgAnthropicModel" placeholder="e.g. claude-opus-4-6">
            </div>
            <div class="form-group">
              <label class="form-label">Base URL (optional)</label>
              <input class="form-input" id="cfgAnthropicBase" placeholder="https://api.anthropic.com">
            </div>
          </div>
          <button class="btn settings-save" data-act="saveAnthropicCfg">Save</button>
        </div>

        <div class="settings-section">
          <h3>OpenAI <span id="openaiKeyStatus"></span></h3>
          <div class="form-group">
            <label class="form-label">API Key (leave blank to keep existing)</label>
            <input class="form-input" id="cfgOpenAIKey" type="password" placeholder="sk-...">
          </div>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label">Model</label>
              <input class="form-input" id="cfgOpenAIModel" placeholder="e.g. gpt-4o">
            </div>
            <div class="form-group">
              <label class="form-label">Base URL (optional)</label>
              <input class="form-input" id="cfgOpenAIBase" placeholder="https://api.openai.com/v1">
            </div>
          </div>
          <button class="btn settings-save" data-act="saveOpenAICfg">Save</button>
        </div>

        <div class="settings-section">
          <h3>Ollama</h3>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label">Base URL</label>
              <input class="form-input" id="cfgOllamaBase" placeholder="http://localhost:11434">
            </div>
            <div class="form-group">
              <label class="form-label">Model</label>
              <input class="form-input" id="cfgOllamaModel" placeholder="e.g. llama3.2">
            </div>
          </div>
          <button class="btn settings-save" data-act="saveOllamaCfg">Save</button>
        </div>
        </div>

        <div class="settings-section">
          <h3>Speech-to-text <span id="sttKeyStatus"></span></h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">
            The key behind the <strong>Dictate</strong> button on the Tasks tab and on the display
            glasses. Transcription is hosted (Groq Whisper) — the hub never runs a speech model on
            the control-plane host. Set once here and every project can use it.
          </p>
          <div class="form-group">
            <label class="form-label" for="cfgGroqKey">Groq API key (leave blank to keep existing)</label>
            <input class="form-input" id="cfgGroqKey" type="password" autocomplete="off" placeholder="gsk_...">
          </div>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
            <button class="btn settings-save" data-act="saveSTTCfg">Save</button>
            <button class="btn danger" id="sttClearBtn" style="display:none" data-act="clearSTTCfg">Clear key</button>
          </div>
          <div id="sttStatusNote" style="font-size:12px;color:var(--muted);margin-top:10px"></div>
        </div>

        <div class="settings-section" id="oidcPanel" data-global-perm="user.manage" data-perm-hide>
          <h3>Single sign-on (OIDC) <span id="oidcStatus"></span></h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">
            Authenticate dashboard users against your identity provider instead of a shared token.
            With it on, every browser request needs a provider session, projects created here are
            owned by the user who created them, and roles come from the claims your IdP releases.
            The static <code>--token</code> keeps working for automation.
          </p>
          <div id="oidcRestartNote" style="display:none"></div>
          <label style="display:flex;align-items:center;gap:8px;font-size:13px;margin-bottom:12px">
            <input type="checkbox" id="oidcEnabled">
            Require single sign-on for the dashboard
          </label>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="oidcIssuer">Issuer URL</label>
              <input class="form-input" id="oidcIssuer" autocomplete="off" placeholder="https://login.microsoftonline.com/&lt;tenant&gt;/v2.0">
            </div>
            <div class="form-group">
              <label class="form-label" for="oidcRedirectUrl">Redirect URL</label>
              <input class="form-input" id="oidcRedirectUrl" autocomplete="off" placeholder="https://cloop.example.com/auth/callback">
            </div>
          </div>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="oidcClientId">Client ID</label>
              <input class="form-input" id="oidcClientId" autocomplete="off" placeholder="cloop-dashboard">
            </div>
            <div class="form-group">
              <label class="form-label" for="oidcClientSecret">Client secret <span id="oidcSecretState" class="muted"></span></label>
              <input class="form-input" id="oidcClientSecret" type="password" autocomplete="off" placeholder="leave blank to keep existing">
            </div>
          </div>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px">
            <button class="btn" data-act="oidcTestIssuer">Test connection</button>
            <button class="btn danger" id="oidcClearSecretBtn" style="display:none" data-act="oidcClearSecret">Clear secret</button>
            <span id="oidcTestNote" style="font-size:12px;color:var(--muted)"></span>
          </div>

          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="oidcScopes">Scopes (comma separated)</label>
              <input class="form-input" id="oidcScopes" autocomplete="off" placeholder="openid, profile, email">
            </div>
            <div class="form-group">
              <label class="form-label" for="oidcCookieSecure">Session cookie Secure flag</label>
              <select class="form-select" id="oidcCookieSecure">
                <option value="auto">auto — set when the request arrived over TLS</option>
                <option value="always">always</option>
                <option value="never">never (development only)</option>
              </select>
            </div>
          </div>

          <h4 style="margin-top:20px">Who gets in</h4>
          <p style="font-size:12px;color:var(--muted);margin-bottom:8px">
            The default role applies to a signed-in user matching no mapping below.
            <strong>none</strong> denies everything, which is the safe default. With the default role
            unset and no mappings, RBAC is off: everyone who can sign in has full access, so saving
            that asks first. A hub with no administrator cannot be administered, so at least one admin
            email or a mapping granting <code>admin</code> to the whole hub (no project or executor) is
            required before SSO can be turned on.
          </p>
          <div id="oidcRbacNote" style="display:none"></div>
          <button class="btn" id="oidcEnforceBtn" style="display:none;margin-bottom:12px" data-act="oidcEnforce">Enforce deny-by-default</button>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="oidcAdminEmails">Admin emails (comma separated)</label>
              <input class="form-input" id="oidcAdminEmails" autocomplete="off" placeholder="ops@example.com">
            </div>
            <div class="form-group">
              <label class="form-label" for="oidcDefaultRole">Default role</label>
              <select class="form-select" id="oidcDefaultRole"></select>
            </div>
          </div>
          <div class="table-scroll" style="overflow-x:auto">
            <table class="data-table">
              <thead><tr><th>Claim</th><th>Value</th><th>Role</th><th>Project</th><th>Executor</th><th></th></tr></thead>
              <tbody id="oidcMappingsBody"></tbody>
            </table>
          </div>
          <div id="oidcMappingsEmpty" class="muted" style="font-size:12px;margin:8px 0"></div>
          <button class="btn" data-act="oidcAddMapping">Add role mapping</button>

          <h4 style="margin-top:20px">Sessions</h4>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="oidcSessionTtl">Absolute lifetime (hours)</label>
              <input class="form-input" id="oidcSessionTtl" type="number" autocomplete="off">
            </div>
            <div class="form-group">
              <label class="form-label" for="oidcIdleTimeout">Idle timeout (hours)</label>
              <input class="form-input" id="oidcIdleTimeout" type="number" autocomplete="off">
            </div>
          </div>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="oidcRefreshInterval">Re-check with the IdP every (minutes, -1 to disable)</label>
              <input class="form-input" id="oidcRefreshInterval" type="number" autocomplete="off">
            </div>
            <div class="form-group">
              <label class="form-label" for="oidcMaxClaimAge">Max claim age for privileged actions (minutes, -1 to disable)</label>
              <input class="form-input" id="oidcMaxClaimAge" type="number" autocomplete="off">
            </div>
          </div>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="oidcClockSkew">Clock skew allowance (seconds, -1 for none)</label>
              <input class="form-input" id="oidcClockSkew" type="number" autocomplete="off">
            </div>
            <div class="form-group">
              <label style="display:flex;align-items:center;gap:8px;font-size:13px;margin-top:26px">
                <input type="checkbox" id="oidcRequireIdp">
                Refuse to start if the IdP is unreachable
              </label>
              <label style="display:flex;align-items:center;gap:8px;font-size:13px;margin-top:8px">
                <input type="checkbox" id="oidcRequireRbac">
                Refuse to start without a role policy
              </label>
            </div>
          </div>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="oidcSudoMaxAge">Privileged actions need a sign-in from the last (minutes, -1 to turn off)</label>
              <input class="form-input" id="oidcSudoMaxAge" type="number" autocomplete="off">
              <div class="form-hint">Creating secrets and grants, minting tokens, editing this block, attaching to a
                sandbox and the other admin actions first ask a session signed in longer ago than this to confirm it
                is its owner at the identity provider. API tokens and the static token are not asked.</div>
            </div>
          </div>

          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:12px">
            <button class="btn settings-save" data-act="saveOIDCSettings">Save</button>
          </div>
          <div id="oidcStatusNote" style="font-size:12px;color:var(--muted);margin-top:10px"></div>
        </div>

        <div class="settings-section" id="scimPanel" data-global-perm="user.manage" data-perm-hide>
          <h3>Provisioning (SCIM) <span id="scimStatus"></span></h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">
            The identity provider creates, deactivates and deletes this hub's users over SCIM 2.0. Deactivating
            an account there suspends it here at once &mdash; its sessions, API tokens, glasses links, leases and
            running tasks end, and a deny binding refuses it &mdash; without an administrator. Deleting it runs the
            full offboarding. A role mapping with <code>claim: scim_group</code> grants a provisioned group's
            members a role, read at every request.
          </p>
          <div id="scimBody" style="font-size:12px">Loading…</div>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px">
            <input class="form-input" id="scimCredName" maxlength="64" autocomplete="off"
              placeholder="Credential name, e.g. entra" style="flex:1;min-width:160px" data-enter="scimMint">
            <button class="btn primary" data-act="scimMint">Mint credential</button>
          </div>
          <div id="scimTokenBox" style="display:none;margin-top:10px">
            <label class="form-label">Secret token &mdash; shown once, copy it now</label>
            <input class="form-input" id="scimToken" readonly data-action="selectText"
              style="font-family:monospace;font-size:12px">
          </div>
          <h4 style="margin:14px 0 6px;font-size:13px">Legal holds</h4>
          <p style="font-size:12px;color:var(--muted);margin-bottom:8px">
            An identity under a hold keeps its personal secrets and Claude Code homes through every offboarding
            &mdash; the identity provider's, the offboard-after clock's and an operator's. Access is severed as
            always.
          </p>
          <div id="scimHolds" style="font-size:12px"></div>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:8px">
            <input class="form-input" id="holdIdentity" autocomplete="off" placeholder="email or sub:subject"
              style="flex:1;min-width:160px">
            <input class="form-input" id="holdReason" autocomplete="off" maxlength="1000"
              placeholder="The matter, e.g. LH-17" style="flex:1;min-width:160px" data-enter="holdPlace">
            <button class="btn" data-act="holdPlace">Place hold</button>
          </div>
        </div>

        <div class="settings-section" id="customerSection" style="display:none">
          <h3>Customer <span id="customerBadge" class="badge"></span></h3>
          <div id="customerBody" style="font-size:13px"></div>
        </div>

        <div class="settings-section" id="teamsSection" data-global-perm="user.manage" data-perm-hide>
          <h3>Teams <span id="teamsBadge" class="badge"></span></h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">
            Named groups of people a project can be shared with, at a role, from the project&rsquo;s Members card.
            Projects are private to whoever created them until they are shared. Who is on a team decides who reaches
            every project shared with it, so only administrators keep them. A team can follow a group from your identity
            provider, or one it provisions over SCIM, so its members stay where you already manage them.
          </p>
          <div id="teamsList" style="margin-bottom:12px"></div>
          <div style="padding-top:12px;border-top:1px solid var(--border)">
            <div style="font-weight:600;margin-bottom:8px">Create a team</div>
            <div class="form-row"><label for="teamSlug">Slug</label>
              <input type="text" id="teamSlug" class="input" placeholder="payments" autocomplete="off" maxlength="63" spellcheck="false"></div>
            <div class="form-row"><label for="teamName">Name</label>
              <input type="text" id="teamName" class="input" placeholder="Payments" autocomplete="off" maxlength="100"></div>
            <div class="form-row"><label for="teamDescription">Description</label>
              <input type="text" id="teamDescription" class="input" placeholder="optional" autocomplete="off" maxlength="500"></div>
            <div class="form-row"><label for="teamIdPGroup">Identity-provider group</label>
              <input type="text" id="teamIdPGroup" class="input" placeholder="optional: everyone whose sign-in carries it is on the team" autocomplete="off" maxlength="256"></div>
            <div class="form-row" id="teamSCIMGroupRow" style="display:none"><label for="teamSCIMGroup">Provisioned group</label>
              <input type="text" id="teamSCIMGroup" class="input" placeholder="optional: everyone provisioned into it is on the team" autocomplete="off" maxlength="256"></div>
            <button class="btn settings-save" data-act="teamCreate">Create team</button>
          </div>
          <div id="teamsNote" style="font-size:12px;color:var(--muted);margin-top:8px;white-space:pre-wrap"></div>
        </div>

        <div class="settings-section" id="staticTokenPanel" data-global-perm="token.admin" data-perm-hide>
          <h3>Static admin token <span id="staticTokenBadge"></span></h3>
          <div id="staticTokenBody" style="font-size:12px"></div>
          <div id="staticTokenActions" style="display:none;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px">
            <input class="form-input" id="staticTokenReason" autocomplete="off" maxlength="1000"
              placeholder="Why it is retired (recorded in the audit trail)" style="flex:1;min-width:200px">
            <button class="btn danger" data-act="retireStaticToken">Retire</button>
          </div>
        </div>

        <div class="settings-section" id="telemetryPolicySection" data-global-perm="user.manage" data-perm-hide>
          <h3>Telemetry <span id="telemetryPolicyBadge" class="badge"></span></h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">
            A trail of what this hub's front ends did &mdash; gestures, views, requests, errors &mdash;
            read on the Telemetry tab. Off until switched on; each front end asks before it sends.
          </p>
          <label style="display:flex;align-items:center;gap:8px;font-size:13px">
            <input type="checkbox" id="telemetryPolicyEnabled" data-change="onTelemetryPolicyToggle">
            Collect a diagnostic trail
          </label>
          <div id="telemetryPolicySources" style="margin:8px 0 0 24px;display:flex;gap:16px;flex-wrap:wrap"></div>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:12px">
            <button class="btn settings-save" id="telemetryPolicySave" data-act="saveTelemetryPolicy">Save</button>
            <span id="telemetryPolicyStored" style="font-size:12px;color:var(--muted)"></span>
          </div>
          <div id="telemetryPolicyNote" style="font-size:12px;color:var(--muted);margin-top:10px"></div>
        </div>

        <div class="settings-section" id="notifySection" data-global-perm="user.manage" data-perm-hide>
          <h3>Notifications <span id="notifyBadge" class="badge"></span></h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">
            Tell approvers when an access request or an API token is waiting on them &mdash; when a request is filed,
            12 hours before it lapses, when it is decided, withdrawn or lapses, and when a token starts waiting.
            Messages carry identities, credential names, subjects and a link to the dashboard; never a credential or a
            requester's justification. Posted by the cluster leader, once, over https only.
          </p>
          <div id="notifyList" style="margin-bottom:12px"></div>
          <div id="notifyRefused" class="sec-banner" style="display:none;margin-bottom:12px"></div>
          <div style="padding-top:12px;border-top:1px solid var(--border)">
            <div style="font-weight:600;margin-bottom:8px">Add or change a webhook</div>
            <div class="form-row"><label for="notifyName">Name</label>
              <input type="text" id="notifyName" class="input" placeholder="approvers-slack" autocomplete="off" maxlength="32"></div>
            <div class="form-row"><label for="notifyType">Type</label><select id="notifyType" class="form-select"></select></div>
            <div class="form-row"><label for="notifyURL">Webhook URL</label>
              <input type="password" id="notifyURL" class="input" placeholder="https://hooks.slack.com/services/…" autocomplete="off"></div>
            <div class="form-row"><label for="notifyURLEnv">or the hub's environment variable holding it</label>
              <input type="text" id="notifyURLEnv" class="input" placeholder="CLOOP_NOTIFY_APPROVERS" autocomplete="off"></div>
            <div class="form-row"><label>Events</label><div id="notifyEvents" style="display:flex;gap:12px;flex-wrap:wrap"></div></div>
            <div class="form-row"><label for="notifyAllow">Private receiver addresses</label>
              <input type="text" id="notifyAllow" class="input" placeholder="only for a receiver inside your network, e.g. 10.20.0.15" autocomplete="off"></div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
              <button class="btn settings-save" data-act="notifyAdd">Save webhook</button>
            </div>
          </div>
          <div class="form-row" style="margin-top:12px"><label for="notifyDashboardURL">Dashboard URL in messages</label>
            <input type="text" id="notifyDashboardURL" class="input" autocomplete="off">
            <button class="btn" data-act="saveNotifyDashboard">Save</button></div>
          <div id="notifyLink" style="font-size:12px;color:var(--muted)"></div>
          <div id="notifyNote" style="font-size:12px;color:var(--muted);margin-top:8px;white-space:pre-wrap"></div>
        </div>

        <div class="settings-section" id="ghAppPanel" data-global-perm="secret.grant" data-perm-hide>
          <h3>GitHub Apps</h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">
            Connect a GitHub App so projects can be granted access to specific repositories.
            cloop mints a short-lived installation token per run, scoped by GitHub itself to
            exactly the repositories and permissions granted. When a git proxy is configured the
            token stays in the hub and the sandbox only ever holds a proxy session, so the
            credential is never visible to the agent.
          </p>
          <div id="ghAppList" style="margin-bottom:14px"></div>

          <div style="padding-top:12px;border-top:1px solid var(--border)">
            <div style="font-weight:600;margin-bottom:8px">Connect an App</div>
            <div class="form-row">
              <label for="ghAppId">App ID</label>
              <input type="text" id="ghAppId" class="input" placeholder="1234567" autocomplete="off">
            </div>
            <div class="form-row">
              <label for="ghAppName">Name (optional)</label>
              <input type="text" id="ghAppName" class="input" placeholder="github-acme" autocomplete="off">
            </div>
            <div class="form-row">
              <label for="ghAppBaseUrl">API base URL (GitHub Enterprise only)</label>
              <input type="text" id="ghAppBaseUrl" class="input" placeholder="https://api.github.com" autocomplete="off">
            </div>
            <div class="form-row">
              <label for="ghAppKey">Private key (PEM)</label>
              <textarea id="ghAppKey" class="input" rows="5" spellcheck="false" autocomplete="off"
                placeholder="-----BEGIN RSA PRIVATE KEY-----&#10;..."></textarea>
            </div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
              <button class="btn settings-save" data-act="ghAppDiscover">Find installations</button>
            </div>
            <div id="ghAppInstallations" style="margin-top:12px"></div>
          </div>
        </div>

        <div class="settings-section" data-global-perm="executor.manage" data-perm-hide>
          <h3>USB devices</h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">Hardware attached to enrolled devices. Expose one to a sandbox through a virtual executor of its device.</p>
          <div id="usbList"></div>
        </div>

        <div class="settings-section" id="ciPanel" data-global-perm="secret.grant" data-perm-hide>
          <h3>CI/CD pipelines <span id="ciStatus"></span></h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">
            Let a GitHub Actions job run Claude Code without a long-lived API key in a repository
            secret. The job proves who it is with a short-lived OIDC token, the hub checks it against
            the allowlist below, and hands back a session that relays through this hub. The hub's
            Anthropic credential never reaches the runner, and every call it makes is metered and
            revocable from here.
          </p>
          <label style="display:flex;align-items:center;gap:8px;font-size:13px;margin-bottom:12px">
            <input type="checkbox" id="ciEnabled">
            Accept OIDC federation from CI/CD pipelines
          </label>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="ciAudience">Token audience</label>
              <input class="form-input" id="ciAudience" placeholder="cloop">
            </div>
            <div class="form-group">
              <label class="form-label" for="ciIssuer">Issuer</label>
              <input class="form-input" id="ciIssuer" placeholder="https://token.actions.githubusercontent.com">
            </div>
          </div>
          <div class="form-group">
            <label class="form-label" for="ciDefaultModels">Default model allowlist (comma separated globs)</label>
            <input class="form-input" id="ciDefaultModels" placeholder="claude-sonnet-*, claude-haiku-*">
          </div>
          <button class="btn settings-save" data-act="saveCISettings">Save</button>
          <div id="ciStatusNote" style="font-size:12px;color:var(--muted);margin-top:10px"></div>

          <h4 style="margin-top:20px">Allowlisted pipelines</h4>
          <p style="font-size:12px;color:var(--muted);margin-bottom:8px">
            First match wins, in creation order. A rule must name a repository — either with a
            pattern whose owner is literal, or with a condition that pins
            <code>assertion.repository</code>.
          </p>
          <div class="table-scroll" style="overflow-x:auto">
            <table class="data-table">
              <thead><tr><th>Rule</th><th>State</th><th>Models</th><th>Budget</th><th>Last match</th><th></th></tr></thead>
              <tbody id="ciRulesBody"></tbody>
            </table>
          </div>
          <div id="ciRulesEmpty" class="muted" style="font-size:12px;margin:8px 0"></div>
          <button class="btn" data-act="ciNewRule">Add pipeline rule</button>

          <div id="ciRuleForm" style="display:none;margin-top:16px;padding:12px;border:1px solid var(--border);border-radius:6px">
            <h4 id="ciRuleFormTitle">Add pipeline rule</h4>
            <div class="form-row">
              <div class="form-group">
                <label class="form-label" for="ciRuleName">Name</label>
                <input class="form-input" id="ciRuleName" placeholder="acme/tool releases">
              </div>
              <div class="form-group">
                <label class="form-label" for="ciRuleRepo">Repository (owner must be literal)</label>
                <input class="form-input" id="ciRuleRepo" placeholder="acme/tool or acme/*">
              </div>
            </div>
            <div class="form-row">
              <div class="form-group">
                <label class="form-label" for="ciRuleRef">Ref</label>
                <input class="form-input" id="ciRuleRef" placeholder="refs/heads/main or refs/heads/**">
              </div>
              <div class="form-group">
                <label class="form-label" for="ciRuleWorkflow">Workflow</label>
                <input class="form-input" id="ciRuleWorkflow" placeholder="release, or the .yml path">
              </div>
            </div>
            <div class="form-row">
              <div class="form-group">
                <label class="form-label" for="ciRuleEnv">Environment</label>
                <input class="form-input" id="ciRuleEnv" placeholder="production">
              </div>
              <div class="form-group">
                <label class="form-label" for="ciRuleActor">Actor</label>
                <input class="form-input" id="ciRuleActor" placeholder="dana">
              </div>
              <div class="form-group">
                <label class="form-label" for="ciRuleEvent">Event</label>
                <input class="form-input" id="ciRuleEvent" placeholder="push">
              </div>
            </div>
            <div class="form-group">
              <label class="form-label" for="ciRuleCondition">Condition (CEL over the token claims)</label>
              <input class="form-input" id="ciRuleCondition" style="font-family:monospace;font-size:12px"
                     placeholder='assertion.repository == "acme/tool" &amp;&amp; assertion.ref.startsWith("refs/heads/release/")'>
              <p style="font-size:11px;color:var(--muted);margin-top:4px">
                A strict subset: literals, <code>==</code>, <code>!=</code>, <code>in</code>,
                <code>&amp;&amp;</code>, <code>||</code>, <code>!</code>, and
                <code>startsWith</code> / <code>endsWith</code> / <code>contains</code> /
                <code>matches</code>. Anything else is refused when you save, not when a
                pipeline is denied.
              </p>
            </div>
            <div class="form-row">
              <div class="form-group">
                <label class="form-label" for="ciRuleModels">Models (blank inherits the default)</label>
                <input class="form-input" id="ciRuleModels" placeholder="claude-sonnet-*">
              </div>
              <div class="form-group">
                <label class="form-label" for="ciRuleProject">Project (optional; required with sandboxes)</label>
                <input class="form-input" id="ciRuleProject" placeholder="tool" list="ciRuleProjectList">
                <datalist id="ciRuleProjectList"></datalist>
              </div>
            </div>
            <div class="form-group">
              <label class="form-label">Sandboxes</label>
              <div id="ciRuleSandboxes" style="display:flex;flex-direction:column;gap:4px;font-size:12px"></div>
              <p style="font-size:11px;color:var(--muted);margin-top:4px">
                Pick executors, and the pipelines this rule admits run their agent only there: they get
                no Anthropic relay of their own, they hand the hub a task for the project above, and the
                hub runs it in the project's sandbox. An executor picked here runs what these pipelines
                start and nothing else, so one that people use cannot be picked. Clearing every sandbox
                makes the pipelines relay again. The models above apply only to pipelines that relay;
                Max requests also caps how many runs one session starts.
              </p>
            </div>
            <div class="form-row">
              <div class="form-group">
                <label class="form-label" for="ciRuleMaxRequests">Max requests</label>
                <input class="form-input" id="ciRuleMaxRequests" type="number" min="0" placeholder="500">
              </div>
              <div class="form-group">
                <label class="form-label" for="ciRuleMaxOutput">Max output tokens</label>
                <input class="form-input" id="ciRuleMaxOutput" type="number" min="0" placeholder="32000">
              </div>
              <div class="form-group">
                <label class="form-label" for="ciRuleTTL">Session TTL (minutes)</label>
                <input class="form-input" id="ciRuleTTL" type="number" min="1" placeholder="60">
              </div>
            </div>
            <label style="display:flex;align-items:center;gap:8px;font-size:12px;margin-bottom:10px">
              <input type="checkbox" id="ciRuleEnabled" checked>
              Enabled
            </label>
            <div style="display:flex;gap:8px;flex-wrap:wrap">
              <button class="btn primary" data-act="ciSaveRule">Save rule</button>
              <button class="btn" data-act="ciTestRule">Test</button>
              <button class="btn" data-act="ciCancelRule">Cancel</button>
            </div>
            <div id="ciRuleTestResult" style="font-size:12px;margin-top:10px"></div>
          </div>

          <h4 style="margin-top:20px">Live sessions</h4>
          <div class="table-scroll" style="overflow-x:auto">
            <table class="data-table">
              <thead><tr><th>Pipeline</th><th>Rule</th><th>Spend</th><th>Remaining</th><th></th></tr></thead>
              <tbody id="ciSessionsBody"></tbody>
            </table>
          </div>
          <div id="ciSessionsEmpty" class="muted" style="font-size:12px;margin:8px 0"></div>

          <h4 style="margin-top:20px">Runs in sandboxes</h4>
          <p style="font-size:12px;color:var(--muted);margin-bottom:8px">
            Tasks pipelines handed the hub to run in their sandboxes, newest first.
          </p>
          <div class="table-scroll" style="overflow-x:auto">
            <table class="data-table">
              <thead><tr><th>When</th><th>Pipeline</th><th>Project</th><th>Run</th></tr></thead>
              <tbody id="ciRunsBody"></tbody>
            </table>
          </div>
          <div id="ciRunsEmpty" class="muted" style="font-size:12px;margin:8px 0"></div>

          <h4 style="margin-top:20px">Recent exchanges</h4>
          <p style="font-size:12px;color:var(--muted);margin-bottom:8px">
            Every federation attempt, accepted or refused. This is where a pipeline reporting
            <code>403</code> is diagnosed — the refusal it sees carries no detail on purpose.
          </p>
          <div class="table-scroll" style="overflow-x:auto">
            <table class="data-table">
              <thead><tr><th>When</th><th>Pipeline</th><th>Verdict</th><th>Rule</th><th>Detail</th></tr></thead>
              <tbody id="ciExchangesBody"></tbody>
            </table>
          </div>
          <div id="ciExchangesEmpty" class="muted" style="font-size:12px;margin:8px 0"></div>

          <h4 style="margin-top:20px">Workflow snippet</h4>
          <pre id="ciSnippet" style="font-size:11px;background:var(--code-bg,#1e1e1e);color:var(--code-fg,#ddd);padding:10px;border-radius:6px;overflow:auto;max-height:300px"></pre>
          <button class="btn" data-act="copyCISnippet">Copy snippet</button>

          <h4 style="margin-top:20px">Workflow snippet for a rule with sandboxes</h4>
          <p style="font-size:12px;color:var(--muted);margin-bottom:8px">
            The job holds no Anthropic credential and runs no agent: it hands the hub a task and waits
            while the agent works in the sandbox.
          </p>
          <pre id="ciRunsSnippet" style="font-size:11px;background:var(--code-bg,#1e1e1e);color:var(--code-fg,#ddd);padding:10px;border-radius:6px;overflow:auto;max-height:300px"></pre>
          <button class="btn" data-act="copyCIRunsSnippet">Copy snippet</button>
        </div>

        <div class="settings-section">
          <h3>Display glasses</h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">
            Meta Ray-Ban Display glasses can only add an app by URL, so this link carries its own
            credential. It reaches <strong>only the glasses views</strong>: your projects, their task
            lists, and adding a task by dictation. It cannot start a run, change an existing task, or
            read secrets, settings, agent transcripts or the audit log, and it can never see more than
            your own account can. Treat the URL itself as the password — anyone holding it sees your
            projects and tasks until it expires in 30 days. Generating a new link revokes the old one.
          </p>
          <label style="display:flex;align-items:center;gap:8px;font-size:12px;color:var(--muted);margin-bottom:12px">
            <input type="checkbox" id="glassesReadOnly">
            Read-only — cannot add tasks by voice either
          </label>
          <div id="glassesStatus" style="font-size:13px;margin-bottom:12px;color:var(--muted)">Loading…</div>
          <div id="glassesUrlBox" style="display:none;margin-bottom:12px">
            <label class="form-label">Your link — shown once, copy it now</label>
            <input class="form-input" id="glassesUrl" readonly data-action="selectText" style="font-family:monospace;font-size:12px">
            <p id="glassesWarning" style="font-size:12px;color:var(--warn,#e0a800);margin-top:8px"></p>
          </div>
          <button class="btn primary" id="glassesGenBtn" data-act="generateGlassesLink">Generate link</button>
          <button class="btn" id="glassesCopyBtn" data-act="copyGlassesLink" style="display:none">Copy</button>
          <button class="btn danger" id="glassesRevokeBtn" data-act="revokeGlassesLink" style="display:none">Revoke</button>
        </div>

        <div class="settings-section">
          <h3 style="display:flex;align-items:center;gap:12px">
            Build
            <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:auto;font-weight:400" data-action="loadBuildInfo">&#8635; Refresh</button>
          </h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">
            Which build of cloop is serving this dashboard, and how recent it is. A deploy moves
            both the identity and the timestamps below; a deploy that silently failed moves
            neither, which is the only visible symptom of a stale deployment.
          </p>
          <div id="buildInfoBody">
            <div style="font-size:13px;color:var(--muted)">Loading...</div>
          </div>
        </div>

        <div class="settings-section">
          <h3>Hidden Projects</h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">Projects you have hidden from the Projects tab. Hiding is yours alone: it changes nothing for other users, and the project keeps running. Which projects they are is behind the button &mdash; opening Settings does not put their names on screen.</p>
          <button class="btn" id="hiddenProjectsBtn" data-action="openHiddenProjectsModal" disabled>No hidden projects</button>
        </div>

        <div class="settings-section danger-zone proj-only">
          <h3>Danger Zone</h3>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px">Reset clears all step history and resets the project status. The goal and config are preserved.</p>
          <button class="btn danger" data-act="confirmReset">Reset Project State</button>
        </div>
      </div>`);
  };
})();
