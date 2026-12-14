// ── Secrets & grants panel (Tasks 20171, 20175, 20176, 20261, 20271) ───────
//
// Global, maintainer and above. Three tables over the two brokers: what is
// stored, who may use it, and who is holding it right now — then the access
// requests an operator files and a maintainer decides, API tokens, the active
// sessions table, and offboarding.
//
// Plain paths rather than pUrl(): every route here is scopeGlobal and reads
// the control plane's own database, so a ?project_idx would be noise that
// implies a per-project scope the backend does not have.
//
// Nothing in this block ever renders a payload, because no response carries
// one. The only credential-shaped string the panel handles is the one an
// operator types into the Store-a-secret form, which travels outbound only.
//
// Fetched on the tab's first open since Task 20386 (static.go,
// deferredScripts), markup and dialogs included: at 76 KB it was the largest
// fragment first paint carried for a tab most sessions never open. It was
// 22-secrets.js, the sessions table of 26-sessions.js (whose sign-out buttons
// stay in the bundle, in the header) and 31-offboard.js's wiring. It runs
// outside the dashboard's IIFE, so it is handed the helpers it calls, and the
// only name it puts on window is the factory.
(function () {
  'use strict';

  window.cloopSecretsPanel = function (h) {
    const {api, apiMethod, esc, toast, canGlobal, applyPermissionGating} = h;
    const {openOverlay, closeOverlay} = window;
    // ok turns an error body into a rejection. api() resolves one — only a 401
    // and a 403 reject — so a success path that does not check reports a
    // refusal as done: Task 20386 found the Store-a-secret dialog saying
    // "Secret stored" over a 400.
    const ok = d => { if (d && d.error) throw new Error(d.error); return d; };

    const secState = {
      secrets: [],
      grants: [],
      leases: [],
      kinds: [],
      broker: null,
      ticker: null,
      // Who the caller is to personal secrets, and whether this hub lets an
      // owner share a Claude credential (Task 20533).
      identity: '',
      sharing: false,
      shareID: null,
      // The proxy-only credential's form, once loaded (Task 20542).
      egressForm: null,
    };

    function loadSecretsPanel() {
      const loads = [];
      // Secrets, grants and leases are all secret.grant, and since Task 20271 the
      // tab itself opens one rung lower — an operator holding only secret.request
      // reaches this panel to file a request. Firing these three for them would
      // produce three 403s and three audit rows recording their own denial, on
      // every visit, for sections they cannot see.
      // Since Task 20275 the secrets and grants tables open one rung lower again:
      // an operator holding secret.own has personal credentials of their own to
      // manage, and the server sends them their own rows and no others. Leases
      // stayed at secret.grant — a lease is live fleet state with no owner to
      // scope it by — so it is fetched separately rather than riding along and
      // producing a 403 plus an audit row on every operator's visit.
      if (typeof canGlobal !== 'function' || canGlobal('secret.own')) {
        loads.push(loadSecrets(), loadGrants());
      }
      if (typeof canGlobal !== 'function' || canGlobal('secret.grant')) {
        loads.push(loadLeases());
      }
      // Tokens are admin-only and the section is hidden below token.admin, so
      // skip the fetch entirely for a maintainer rather than firing a request
      // whose only outcome is a 403 and an audit row for the denial.
      if (typeof canGlobal !== 'function' || canGlobal('token.admin')) {
        loads.push(loadTokens());
      }
      // Same rule for the sessions table (Task 20176): hidden below session.admin,
      // so a maintainer opening this tab should not fire a request whose only
      // outcome is a 403 and an audit row recording their own denial.
      if (typeof canGlobal !== 'function' || canGlobal('session.admin')) {
        loads.push(loadSessions());
      }
      // Access requests (Task 20271) sit one rung lower: secret.request is an
      // operator permission, so this section is the one part of the tab a
      // non-maintainer can use — and the only one they can use it for is their
      // own requests, which is what the server sends them.
      if (typeof canGlobal !== 'function' || canGlobal('secret.request')) {
        loads.push(loadGrantRequests());
      }
      return Promise.all(loads).then(() => { _secStartTicker(); });
    }

    function loadSecrets() {
      return api('/api/secrets').then(d => {
        d = d || {};
        secState.secrets = Array.isArray(d.secrets) ? d.secrets : [];
        secState.kinds   = Array.isArray(d.kinds) ? d.kinds : [];
        secState.broker  = d.broker || null;
        secState.identity = d.identity || '';
        secState.sharing  = !!d.sharing;
        _secRenderBroker();
        _secRenderSecrets();
        _secRenderORKey();
        return d;
      }).catch(err => _secFail('secSecretsEmpty', 'secSecretsTable', err, 'secrets'));
    }

    function loadGrants() {
      const activeOnly = (document.getElementById('secGrantsActiveOnly') || {}).checked;
      return api('/api/grants' + (activeOnly ? '?active=1' : '')).then(d => {
        d = d || {};
        secState.grants = Array.isArray(d.grants) ? d.grants : [];
        if (d.broker) { secState.broker = d.broker; _secRenderBroker(); }
        _secRenderGrants();
        return d;
      }).catch(err => _secFail('secGrantsEmpty', 'secGrantsTable', err, 'grants'));
    }

    function loadLeases() {
      return api('/api/leases').then(d => {
        d = d || {};
        secState.leases = Array.isArray(d.leases) ? d.leases : [];
        _secRenderLeases();
        return d;
      }).catch(err => _secFail('secLeasesEmpty', 'secLeasesTable', err, 'leases'));
    }

    // _secFail renders a load failure inside the table's empty slot. A 403 is the
    // expected answer for a role below maintainer, not a fault, so it is worded
    // as an answer rather than as an error.
    function _secFail(emptyID, tableID, err, what) {
      const table = document.getElementById(tableID);
      const empty = document.getElementById(emptyID);
      if (table) table.style.display = 'none';
      if (!empty) return;
      empty.style.display = '';
      const msg = (err && err.message) ? String(err.message) : String(err);
      empty.innerHTML = /forbidden|not permit|403/i.test(msg)
        ? 'Your role does not permit managing ' + esc(what) + '.'
        : 'Failed to load ' + esc(what) + ': ' + esc(msg);
    }

    function _secRenderBroker() {
      const el = document.getElementById('secBrokerBanner');
      if (!el) return;
      const b = secState.broker;
      if (!b || b.secrets_available) { el.style.display = 'none'; return; }
      el.style.display = '';
      el.innerHTML = '<span aria-hidden="true">&#9888;</span><span><strong>' +
        esc(b.reason || 'the secret store is unavailable') + '</strong><br>' +
        esc(b.remediation || '') + '</span>';
    }

    // _secFmtDuration renders a countdown compactly: an operator scanning a lease
    // table wants "4m 12s", not an ISO duration.
    function _secFmtDuration(sec) {
      sec = Math.max(0, Math.floor(Number(sec) || 0));
      if (sec <= 0) return 'expired';
      const d = Math.floor(sec / 86400);
      const h = Math.floor((sec % 86400) / 3600);
      const m = Math.floor((sec % 3600) / 60);
      const s = sec % 60;
      if (d > 0) return d + 'd ' + h + 'h';
      if (h > 0) return h + 'h ' + m + 'm';
      if (m > 0) return m + 'm ' + s + 's';
      return s + 's';
    }

    function _secFmtTime(ts) {
      if (!ts) return '—';
      try { return new Date(ts).toLocaleString(); } catch(_) { return String(ts); }
    }

    function _secFmtBytes(n) {
      n = Number(n) || 0;
      if (n <= 0) return 'unlimited';
      const units = ['B','KB','MB','GB','TB'];
      let i = 0;
      while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
      return (Math.round(n * 10) / 10) + ' ' + units[i];
    }

    // _secTTLClass colours a countdown so a lease about to lapse is visible
    // without reading the number.
    function _secTTLClass(sec) {
      if (sec <= 0) return 'sec-ttl gone';
      if (sec < 120) return 'sec-ttl soon';
      return 'sec-ttl';
    }

    function _secChips(values, cls) {
      if (!values || !values.length) return '';
      return values.map(v => '<span class="sec-chip' + (cls ? ' ' + cls : '') + '">' + esc(String(v)) + '</span>').join('');
    }

    // _secOwnerBadge marks whose credential a row is.
    //
    // Three states, because they mean three different things to the person
    // reading the table: "Mine" is yours to grant and delete, a named owner is a
    // colleague's that an admin can see but not spend, and no badge at all is the
    // organisation's shared credential.
    //
    // A fourth since Task 20533: a colleague's Claude credential they shared with
    // you, which you may grant to your projects and give back, never delete.
    function _secOwnerBadge(s) {
      if (!s || !s.personal) return '';
      const shared = Array.isArray(s.shared_with) ? s.shared_with : [];
      const sharedChip = shared.length
        ? ' <span class="sec-chip" title="' + esc('Shared with ' + shared.map(x => x.identity).join(', ') +
            '. They can grant it to the projects they manage, and their runs use it.') + '">shared with ' +
            shared.length + '</span>'
        : '';
      if (s.mine) {
        return ' <span class="sec-chip sec-own-mine" title="' + (shared.length
          ? 'Yours. Only you can delete it or change whom it is shared with.'
          : 'Only you can see, grant or delete this.') + '">Mine</span>' + sharedChip;
      }
      if (s.shared_with_me) {
        return ' <span class="sec-chip sec-own-other" title="' + esc((s.owner || 'Its owner') +
          ' shared this Claude credential with you. Grant it to the projects you manage, and your runs there ' +
          'use it. You never see its value, and only its owner can delete it.') + '">shared by ' +
          esc(s.owner || 'another user') + '</span>';
      }
      return ' <span class="sec-chip sec-own-other" title="Belongs to another user. You can see it because you administer users, but you cannot grant it.">' +
        esc(s.owner || 'another user') + '</span>' + sharedChip;
    }

    function _secRenderSecrets() {
      const body  = document.getElementById('secSecretsBody');
      const table = document.getElementById('secSecretsTable');
      const empty = document.getElementById('secSecretsEmpty');
      const count = document.getElementById('secSecretsCount');
      if (!body) return;

      const rows = secState.secrets;
      if (count) count.textContent = rows.length ? '(' + rows.length + ')' : '';
      if (!rows.length) {
        if (table) table.style.display = 'none';
        if (empty) { empty.style.display = ''; empty.textContent = 'No secrets stored. Add one, then grant it to a project or executor.'; }
        body.innerHTML = '';
        return;
      }
      if (empty) empty.style.display = 'none';
      if (table) table.style.display = '';

      body.innerHTML = rows.map(s =>
        '<tr>' +
          '<td><strong>' + esc(s.name || '') + '</strong>' + _secOwnerBadge(s) + '</td>' +
          '<td>' + _secKindChip(s) + '</td>' +
          '<td class="sec-fp sec-hide-sm" title="A digest of the sealed record, not of the value. Re-storing the same credential yields a different fingerprint.">' +
            esc(s.fingerprint || '—') +
            // A proxy-only credential's value is never shown: its fingerprint
            // and when it last changed stand in for it (Task 20542).
            (s.changed_at ? '<br><span class="sec-count">changed ' + esc(_secFmtTime(s.changed_at)) + '</span>' : '') + '</td>' +
          '<td>' + (s.kind === 'egress_credential'
            ? (s.bindings || 0) + ' bound'
            : (s.active_grants || 0) + ' active' +
              (s.grants > s.active_grants ? ' <span class="sec-count">/ ' + s.grants + '</span>' : '')) + '</td>' +
          '<td class="audit-time sec-hide-sm">' + esc(_secFmtTime(s.created_at)) + '</td>' +
          '<td><div class="sec-actions">' +
            '<button class="btn" data-global-perm="audit.read" data-perm-hide data-sec-audit="' + esc(s.id) + '">Audit</button>' +
            // A secret you own is yours to delete, so your own rows gate on
            // secret.own and the organisation's on secret.revoke. Gating both on
            // secret.revoke would show an operator a Delete button on their own
            // credential that the server then refuses.
            //
            // Written as two whole literal buttons rather than one with a computed
            // data-global-perm, because TestFrontendPermissionAttributesAreValid
            // reads these attributes statically to catch a misspelled permission —
            // and a gate whose value it cannot read is a gate that never denies.
            //
            // Sharing (Task 20533): the owner's Share button on a Claude credential,
            // and on a colleague's credential shared with you a Give back button
            // in place of Delete, which only its owner may do.
            (s.mine && (s.shareable || (s.shared_with || []).length)
              ? '<button class="btn" data-global-perm="secret.own" data-sec-share="' + esc(s.id) + '">Share</button>'
              : '') +
            (s.shared_with_me
              ? '<button class="btn" data-global-perm="secret.own" data-sec-giveback="' + esc(s.id) +
                '" title="Take it off your list. The grants you made of it are revoked.">Give back</button>'
              : (s.mine
                ? '<button class="btn" data-global-perm="secret.own" data-sec-delete="' + esc(s.id) + '">Delete</button>'
                : '<button class="btn" data-global-perm="secret.revoke" data-sec-delete="' + esc(s.id) + '">Delete</button>')) +
          '</div></td>' +
        '</tr>'
      ).join('');

      body.querySelectorAll('[data-sec-delete]').forEach(btn => {
        btn.addEventListener('click', () => deleteSecret(btn.getAttribute('data-sec-delete')));
      });
      body.querySelectorAll('[data-sec-share]').forEach(btn => {
        btn.addEventListener('click', () => openShareModal(btn.getAttribute('data-sec-share')));
      });
      body.querySelectorAll('[data-sec-giveback]').forEach(btn => {
        btn.addEventListener('click', () => giveBackShare(btn.getAttribute('data-sec-giveback')));
      });
      body.querySelectorAll('[data-sec-audit]').forEach(btn => {
        btn.addEventListener('click', () => secretsAuditFor('secret', btn.getAttribute('data-sec-audit')));
      });
      _secApplyGating();
    }

    // _secKindChip names a secret's kind; a proxy-only credential's says what
    // presents it and how (Task 20542).
    function _secKindChip(s) {
      if (s.kind !== 'egress_credential') return '<span class="sec-chip kind">' + esc(s.kind || '') + '</span>';
      const scheme = (s.metadata || {})['egress_credential.scheme'] || '';
      return '<span class="sec-chip kind" title="Presented by the hub\u2019s egress proxy; no sandbox receives it">' +
        'egress proxy' + (scheme ? ' \u00b7 ' + esc(scheme) : '') + '</span>';
    }

    // _secConstraintCell renders a grant's allowlist. Every dimension present is
    // shown: a grant whose constraints an operator cannot see at a glance is one
    // they cannot audit, which is the whole reason this panel exists.
    function _secConstraintCell(g) {
      const c = g.constraints || {};
      const parts = [];
      const add = (label, chips) => {
        if (chips) parts.push('<div><span class="sec-count">' + label + '</span> ' + chips + '</div>');
      };
      add('repos', _secChips(c.repos));
      add('perms', _secChips(c.permissions));
      // A branch list is only as real as the git proxy behind it (Task 20340), so
      // the row says what it amounts to on this hub rather than just listing it.
      const brNote = {
        proxy: ['ok', 'enforced by the git proxy'],
        read_only: ['warn', 'no git proxy: delivered read-only'],
        not_delivered: ['warn', 'no git proxy: not delivered'],
        unavailable: ['warn', 'git proxy down: not delivered']
      }[g.branch_enforcement];
      add('branches', c.branches && c.branches.length ? _secChips(c.branches) + (brNote
        ? ' <span class="sec-chip ' + brNote[0] + '">' + brNote[1] + '</span>' : '') : '');
      add('contexts', _secChips(c.contexts));
      add('namespaces', _secChips(c.namespaces));
      // Verbs are the one dimension whose empty value is not "unset" but a policy
      // of its own, so the row renders the *effective* set rather than a blank an
      // operator would read as "anything goes". Whether that set writes comes from
      // the server (constraints.read_only) rather than from a second copy of the
      // rule here — the two disagreeing would be a badge that lies about a cluster
      // credential, which is the one thing this cell exists to prevent.
      if (g.kind === 'kubeconfig') {
        add('verbs', _secChips((c.verbs && c.verbs.length) ? c.verbs : ['get','list','watch']) +
          (c.read_only
            ? ' <span class="sec-chip ok" title="Read-only: nothing this grant permits can create, change or delete anything in the cluster.">read-only</span>'
            : ' <span class="sec-chip warn" title="This grant carries a write verb, so the holder can change the cluster within the granted contexts and namespaces.">writes</span>'));
      }
      add('hosts', _secChips(c.hosts));
      add('cidrs', _secChips(c.cidrs));
      add('ports', _secChips(c.ports));
      add('methods', _secChips(c.methods));
      add('registries', _secChips(c.registries));
      add('env keys', _secChips(c.env_keys));
      if (c.max_bytes_up || c.max_bytes_down) {
        parts.push('<div><span class="sec-count">quota</span> ' +
          '&uarr; ' + esc(_secFmtBytes(c.max_bytes_up)) + ' &nbsp; &darr; ' + esc(_secFmtBytes(c.max_bytes_down)) + '</div>');
      }
      if (c.session_ttl_seconds) {
        parts.push('<div><span class="sec-count">session</span> ' + esc(_secFmtDuration(c.session_ttl_seconds)) + '</div>');
      }
      // Where the allowlist above is actually checked. Two kinds send this, because
      // they are the two whose grant can say more than the delivered payload
      // enforces: a github_pat's repository list is otherwise checked by a helper
      // inside the sandbox, and a kubeconfig's verbs have no representation in the
      // file at all. The row already shows "repos acme/*" or "verbs create" either
      // way, so without this the two cases are indistinguishable — which is the
      // case worth marking.
      //
      // The wording follows the kind rather than the mode, because the remedy
      // differs: a kubeconfig row telling an operator to enable the git proxy
      // names a setting that would not change anything about this grant.
      const kube = g.kind === 'kubeconfig';
      if (kube && g.kube_delivery) {
        // What the broker does with this grant on this hub (Task 20420): the
        // server decides, from the same rule the broker applies, so the badge
        // cannot claim a delivery the lease will refuse.
        parts.push('<div><span class="sec-count">delivery</span> ' + _secKubeDeliveryChip(g) + '</div>');
      } else if (g.enforcement === 'proxy') {
        parts.push('<div><span class="sec-count">enforced</span> ' +
          '<span class="sec-chip ok" title="' + (kube
            ? 'The Kubernetes access monitor stands between the sandbox and the API server. ' +
              'Contexts, namespaces and verbs are checked outside the sandbox, on every request.'
            : 'The git proxy holds the token. The repository allowlist and ref policy are ' +
              'enforced outside the sandbox, which never sees the credential.') +
          '">&#128274; ' + (kube ? 'kube monitor' : 'git proxy') + '</span></div>');
      } else if (g.enforcement === 'unguarded') {
        parts.push('<div><span class="sec-count">enforced</span> ' +
          '<span class="sec-chip warn" title="' + (kube
            ? 'The kubeconfig is delivered into the sandbox and nothing checks the verbs on it — ' +
              'a kubeconfig has no field for them, so the cluster\'s own RBAC is the only limit. ' +
              'Enable executors.kube_guard to enforce this grant outside the sandbox.'
            : 'The token is delivered into the sandbox and the allowlist is enforced by a ' +
              'credential helper the workload could read around. Enable executors.git_proxy to ' +
              'hold the token on the hub instead.') +
          '">&#9888; in sandbox</span></div>');
      }
      return parts.length ? parts.join('') : '<span class="sec-count">' + esc(g.summary || 'none') + '</span>';
    }

    // _secKubeDeliveryChip renders a kubeconfig grant's kube_delivery. A grant
    // that claims namespaces or verbs is refused on a hub with no monitor,
    // unless an administrator acknowledged it — and then the row says who did,
    // when and why, for as long as it stands.
    function _secKubeDeliveryChip(g) {
      const ack = g.unguarded_ack || {};
      const chip = {
        monitor: ['ok', '&#128274; kube monitor',
          'The Kubernetes access monitor stands between the sandbox and the API server. Contexts, ' +
          'namespaces and verbs are checked outside the sandbox, on every request.'],
        monitor_down: ['warn', 'kube monitor down: not delivered',
          'executors.kube_guard is enabled and the monitor is not running, so no kubeconfig is delivered ' +
          'until it is.'],
        refused: ['warn', 'no kube monitor: not delivered',
          'This grant names namespaces or verbs, which only the Kubernetes access monitor enforces, and ' +
          'this hub runs none — without it a namespace is only kubectl\'s default and verbs are not checked ' +
          'at all. It is refused at every dispatch. Enable executors.kube_guard (tls: auto), or have an ' +
          'administrator acknowledge delivering it unenforced.'],
        acknowledged: ['warn', '&#9888; unguarded, acknowledged by ' + esc(ack.by || '?'),
          'Delivered without the Kubernetes access monitor on ' + (ack.by || '?') + '\'s acknowledgement of ' +
          _secFmtTime(ack.at) + ': ' + (ack.reason || '') + '. The sandbox holds the cluster credential; ' +
          'this grant\'s namespaces and verbs are not enforced.'],
        unconstrained: ['warn', '&#9888; in sandbox',
          'The grant claims every verb in every namespace, so its kubeconfig is delivered into the sandbox ' +
          'and the cluster\'s own RBAC is the only limit.'],
        monitor_required: ['warn', 'needs the kube monitor',
          'A Kubernetes share the hub renews may create its own tokens, so it is delivered only through ' +
          'the Kubernetes access monitor, and this hub runs none.']
      }[g.kube_delivery];
      if (!chip) return '';
      return '<span class="sec-chip ' + chip[0] + '" title="' + esc(chip[2]) + '">' + chip[1] + '</span>';
    }

    // _secLabelMatches says which executors a label selector reaches now (Task
    // 20432) — their names, or that none carries the labels yet, which is why
    // such a grant delivers nothing. Empty for any other subject.
    function _secLabelMatches(m) {
      if (!m) return '';
      if (m.unknown) return '<div class="sec-hint sec-label-matches">' + esc(m.unknown) + '</div>';
      const list = Array.isArray(m.executors) ? m.executors : [];
      if (!list.length) {
        return '<div class="sec-hint sec-label-matches" data-label-matches="none">Matches no executor now: ' +
          'it reaches one only when an executor carries these labels.</div>';
      }
      const names = list.map(e => '<code>' + esc(e.id) + '</code>' +
        (e.name && e.name !== e.id ? ' ' + esc(e.name) : '') +
        (e.device ? ' (on ' + esc(e.device) + ')' : '')).join(', ');
      return '<div class="sec-hint sec-label-matches" data-label-matches="' + list.length + '">Matches now: ' +
        names + '</div>';
    }

    // _secDelegateNote names who made a grant of a colleague's shared credential
    // (Task 20533): it stands only while the share does.
    function _secDelegateNote(g) {
      if (!g || !g.delegate) return '';
      return '<div class="sec-hint">granted by ' + esc(g.delegate) + ', with whom ' + esc(g.owner || 'its owner') +
        ' shared it; revoked if the share ends</div>';
    }

    function _secRenderGrants() {
      const body  = document.getElementById('secGrantsBody');
      const table = document.getElementById('secGrantsTable');
      const empty = document.getElementById('secGrantsEmpty');
      const count = document.getElementById('secGrantsCount');
      if (!body) return;

      const rows = secState.grants;
      if (count) count.textContent = rows.length ? '(' + rows.length + ')' : '';
      if (!rows.length) {
        if (table) table.style.display = 'none';
        if (empty) { empty.style.display = ''; empty.textContent = 'No grants.'; }
        body.innerHTML = '';
        return;
      }
      if (empty) empty.style.display = 'none';
      if (table) table.style.display = '';

      const now = Date.now();
      body.innerHTML = rows.map(g => {
        // Recompute the countdown client-side so the ticker can refresh it
        // without a round trip; the server's value is the reference at load.
        let remaining = Number(g.remaining_seconds) || 0;
        if (g.active && g.expires_at) {
          remaining = Math.max(0, Math.floor((new Date(g.expires_at).getTime() - now) / 1000));
        }
        const resource = g.source === 'egress'
          ? 'the hub&rsquo;s Internet connection'
          : (esc(g.secret_name || g.secret_id || '—'));
        return '<tr>' +
          '<td><span class="sec-chip kind">' + esc(g.kind || '') + '</span></td>' +
          '<td>' + resource + '</td>' +
          '<td class="audit-entity">' + esc(g.subject || '') +
            (g.scope ? ' <span class="sec-chip">' + esc(g.scope) + '</span>' : '') +
            _secLabelMatches(g.label_matches) + _secDelegateNote(g) + '</td>' +
          '<td class="sec-hide-sm">' + _secConstraintCell(g) + '</td>' +
          '<td><span class="sec-status ' + esc(g.status || '') + '">' + esc(g.status || '') + '</span></td>' +
          '<td class="' + _secTTLClass(g.active ? remaining : 0) + '">' +
            (g.active ? esc(_secFmtDuration(remaining)) : '—') + '</td>' +
          '<td><div class="sec-actions">' +
            '<button class="btn" data-global-perm="audit.read" data-perm-hide data-grant-audit="' + esc(g.id) + '">Audit</button>' +
            (g.status === 'revoked' ? '' :
              '<button class="btn" data-global-perm="secret.revoke" data-grant-revoke="' + esc(g.id) + '">Revoke</button>') +
            // The unguarded acknowledgement is an administrator's (Task 20420):
            // offered where the grant is refused for want of a monitor, and
            // withdrawable for as long as it stands.
            (g.active && g.kube_delivery === 'refused'
              ? '<button class="btn" data-global-perm="user.manage" data-perm-hide data-grant-unguarded="' + esc(g.id) +
                '" title="Record that this grant may be delivered without the Kubernetes access monitor">Acknowledge unguarded</button>'
              : '') +
            (g.unguarded_ack
              ? '<button class="btn" data-global-perm="user.manage" data-perm-hide data-grant-unguarded-withdraw="' +
                esc(g.id) + '">Withdraw acknowledgement</button>'
              : '') +
          '</div></td>' +
        '</tr>';
      }).join('');

      body.querySelectorAll('[data-grant-revoke]').forEach(btn => {
        btn.addEventListener('click', () => revokeGrant(btn.getAttribute('data-grant-revoke')));
      });
      body.querySelectorAll('[data-grant-unguarded]').forEach(btn => {
        btn.addEventListener('click', () => acknowledgeUnguarded(btn.getAttribute('data-grant-unguarded')));
      });
      body.querySelectorAll('[data-grant-unguarded-withdraw]').forEach(btn => {
        btn.addEventListener('click', () => withdrawUnguarded(btn.getAttribute('data-grant-unguarded-withdraw')));
      });
      body.querySelectorAll('[data-grant-audit]').forEach(btn => {
        btn.addEventListener('click', () => secretsAuditFor('grant', btn.getAttribute('data-grant-audit')));
      });
      _secApplyGating();
    }

    function _secRenderLeases() {
      const body  = document.getElementById('secLeasesBody');
      const table = document.getElementById('secLeasesTable');
      const empty = document.getElementById('secLeasesEmpty');
      const count = document.getElementById('secLeasesCount');
      if (!body) return;

      const rows = secState.leases;
      if (count) count.textContent = rows.length ? '(' + rows.length + ')' : '';
      if (!rows.length) {
        if (table) table.style.display = 'none';
        if (empty) empty.style.display = '';
        body.innerHTML = '';
        return;
      }
      if (empty) empty.style.display = 'none';
      if (table) table.style.display = '';

      const now = Date.now();
      body.innerHTML = rows.map(l => {
        const remaining = l.expires_at
          ? Math.max(0, Math.floor((new Date(l.expires_at).getTime() - now) / 1000))
          : (Number(l.remaining_seconds) || 0);
        const mats = (l.materials || []).map(m => m.withdrawn
          ? '<span class="sec-chip warn" title="taken back; the lease keeps its other grants">' +
              esc(m.secret_name || m.secret_id || '') + ' &middot; withdrawn</span>'
          : '<span class="sec-chip kind" title="' + esc(m.summary || '') + '">' +
              esc(m.secret_name || m.secret_id || '') + ' &middot; ' + esc(m.kind || '') + '</span>'
        ).join('');
        return '<tr>' +
          '<td><strong>' + esc(l.executor_id || '—') + '</strong></td>' +
          '<td class="audit-entity">' + esc(l.project_name || l.project_path || '—') + '</td>' +
          '<td>' + (mats || '<span class="sec-count">none</span>') + '</td>' +
          '<td class="' + _secTTLClass(remaining) + '">' + esc(_secFmtDuration(remaining)) + '</td>' +
          '<td>' + _secRevocationCell(l) + '</td>' +
          '<td class="audit-time sec-hide-sm">' + esc(_secFmtTime(l.issued_at)) + '</td>' +
          '<td><div class="sec-actions">' +
            '<button class="btn" data-global-perm="secret.revoke" data-lease-revoke="' + esc(l.id) + '">Revoke</button>' +
            '<button class="btn danger" data-global-perm="secret.revoke" data-lease-kill="' + esc(l.id) + '">Revoke &amp; kill</button>' +
          '</div></td>' +
        '</tr>';
      }).join('');

      body.querySelectorAll('[data-lease-revoke]').forEach(btn => {
        btn.addEventListener('click', () => revokeLease(btn.getAttribute('data-lease-revoke'), 'scrub'));
      });
      body.querySelectorAll('[data-lease-kill]').forEach(btn => {
        btn.addEventListener('click', () => revokeLease(btn.getAttribute('data-lease-kill'), 'kill'));
      });
      _secApplyGating();
    }

    // _secRevocationCell renders how far a lease's revocation has actually got.
    //
    // The three states are kept distinct rather than collapsed into "revoked"
    // because they are three different security postures. Only "revoked" means an
    // agent confirmed it scrubbed the material; "revoke pending" means the frame
    // is in flight; "unreachable" means the credential is still sitting on a
    // machine the hub cannot talk to. A panel that showed the last of those as a
    // success would let an operator close an incident on a live credential.
    function _secRevocationCell(lease) {
      const revs = lease.revocations || [];
      if (!revs.length) {
        // Never revoked. Say whether it *could* be, because an agent too old to
        // honour the frame is something to find out before the incident, not
        // during it. Why, and what to do, is the hub's to say (revocable_note):
        // the remedy depends on the hub's own build, which this script cannot see.
        if (lease.revocable === false) {
          return '<span class="sec-chip warn" title="' + esc(lease.revocable_note || '') + '">not revocable</span>';
        }
        return '<span class="sec-count">—</span>';
      }

      // Worst state wins, for the same reason the server aggregates that way.
      const rank = { revoked: 0, revoke_pending: 1, failed: 2, unreachable: 3 };
      let worst = revs[0];
      revs.forEach(r => { if ((rank[r.state] || 0) > (rank[worst.state] || 0)) worst = r; });

      const label = {
        revoked: 'revoked',
        revoke_pending: 'revoke pending',
        unreachable: 'unreachable',
        failed: 'failed'
      }[worst.state] || worst.state;

      const cls = worst.state === 'revoked' ? 'ok'
        : worst.state === 'revoke_pending' ? 'kind'
        : 'warn';

      const detail = [];
      if (worst.executor_id) detail.push('executor ' + worst.executor_id);
      if (worst.files_removed) detail.push(worst.files_removed + ' file(s) removed');
      if (worst.env_scrubbed && worst.env_scrubbed.length) {
        detail.push('env dropped: ' + worst.env_scrubbed.join(', '));
      }
      if (worst.egress_dropped) detail.push('egress allowlist dropped');
      if (worst.killed && worst.killed.length) detail.push('killed ' + worst.killed.length + ' task(s)');
      if (worst.error) detail.push(worst.error);
      if (revs.length > 1) detail.push(revs.length + ' holders');

      return '<span class="sec-chip ' + cls + '" title="' + esc(detail.join(' · ')) + '">' + esc(label) + '</span>';
    }

    function _secApplyGating() {
      const panel = document.getElementById('tab-secrets');
      if (panel && typeof applyPermissionGating === 'function') applyPermissionGating(panel);
    }

    // _secStartTicker keeps the countdowns moving. It stops itself the first time
    // it fires while the panel is hidden, so leaving the tab does not leave an
    // interval re-rendering three tables forever.
    function _secStartTicker() {
      if (secState.ticker) return;
      secState.ticker = setInterval(() => {
        const panel = document.getElementById('tab-secrets');
        if (!panel || !panel.classList.contains('active')) { _secStopTicker(); return; }
        _secRenderGrants();
        _secRenderLeases();
        // A pending request is racing a decision deadline, so its countdown moves
        // for the same reason a lease's does. Rendered from cached state — the
        // list itself is refreshed by the secrets_update WebSocket event, never by
        // this interval.
        _reqRender();
      }, 1000);
    }

    function _secStopTicker() {
      if (!secState.ticker) return;
      clearInterval(secState.ticker);
      secState.ticker = null;
    }

    // secretsAuditFor jumps to the Audit panel scoped to one secret or grant. The
    // filters are the Audit panel's own (deferred/audit.js, filterTo), and it may
    // not have been fetched yet.
    function secretsAuditFor(kind, id) {
      return window.panelAct('audit', 'filterTo', kind, id);
    }

    // ── mutations ──

    function deleteSecret(id) {
      const sec = secState.secrets.filter(s => s.id === id)[0];
      const name = (sec && sec.name) || id;
      const live = (sec && sec.active_grants) || 0;
      const bound = (sec && sec.bindings) || 0;
      const warn = live
        ? '\n\n' + live + ' active grant' + (live === 1 ? '' : 's') + ' will be revoked with it. Any project relying on this credential loses it at its next lease.'
        : bound
          ? '\n\n' + bound + ' binding' + (bound === 1 ? '' : 's') + ' end with it: the egress proxy stops presenting it to ' +
            (bound === 1 ? 'its project' : 'their projects') + '\u2019 runs at once.'
          : '';
      if (!confirm('Delete secret "' + name + '"?' + warn)) return;
      apiMethod('DELETE', '/api/secrets/' + encodeURIComponent(id)).then(ok).then(() => {
        toast('Secret deleted', 'ok');
        loadSecrets(); loadGrants();
      }).catch(err => toast('Delete failed: ' + ((err && err.message) || String(err)), 'err'));
    }

    // ── sharing a Claude credential (Task 20533) ──
    //
    // The owner of a personal secret that holds a Claude credential and nothing
    // else shares it with named people, who may then grant it to the projects
    // they manage and whose runs use it. The dialog lists whom it is shared with
    // and stops a share; the server decides what can be shared and says why not.

    function _shareSecret() {
      return secState.secrets.filter(x => x.id === secState.shareID)[0] || null;
    }

    function _shareError(msg) {
      const el = document.getElementById('shareError');
      if (!el) return;
      el.textContent = msg || '';
      el.style.display = msg ? '' : 'none';
    }

    function _shareRender() {
      const sec = _shareSecret();
      const title = document.getElementById('shareTitle');
      if (title) title.textContent = 'Share ' + ((sec && sec.name) || 'a Claude credential');
      const can = !!(sec && sec.shareable);
      const blocked = document.getElementById('shareBlocked');
      if (blocked) {
        blocked.textContent = can ? '' : 'It cannot be shared: ' + ((sec && sec.share_blocked) ||
          'only your own personal secret holding a Claude credential can be') + '.';
        blocked.style.display = can ? 'none' : '';
      }
      const form = document.getElementById('shareForm');
      if (form) form.style.display = can ? '' : 'none';
      const submit = document.getElementById('shareSubmitBtn');
      if (submit) submit.style.display = can ? '' : 'none';
      const list = document.getElementById('shareList');
      if (!list) return;
      const shares = (sec && Array.isArray(sec.shared_with)) ? sec.shared_with : [];
      list.innerHTML = shares.length
        ? shares.map(sh =>
            '<div style="display:flex;align-items:center;gap:8px;padding:6px 0;border-bottom:1px solid var(--border)">' +
              '<span style="flex:1;min-width:0;overflow-wrap:anywhere"><strong>' + esc(sh.identity) + '</strong> ' +
              '<span class="sec-count">since ' + esc(_secFmtTime(sh.shared_at)) + '</span></span>' +
              '<button class="btn" data-global-perm="secret.own" data-share-stop="' + esc(sh.identity) + '">Stop sharing</button>' +
            '</div>').join('')
        : '<div class="sec-hint">Not shared with anyone yet.</div>';
      list.querySelectorAll('[data-share-stop]').forEach(btn => {
        btn.addEventListener('click', () => stopSharing(btn.getAttribute('data-share-stop')));
      });
      _secApplyGating();
    }

    function openShareModal(id) {
      secState.shareID = id;
      const input = document.getElementById('shareWith');
      if (input) input.value = '';
      _shareError('');
      _shareRender();
      openOverlay('share-overlay', {dismiss: closeShareModal, focus: '#shareWith'});
      _secApplyGating();
    }

    function closeShareModal() {
      secState.shareID = null;
      closeOverlay('share-overlay');
    }

    // _shareReload refreshes the tables, then the open dialog from them.
    function _shareReload() {
      const loads = [loadSecrets(), loadGrants()];
      if (typeof canGlobal !== 'function' || canGlobal('secret.grant')) loads.push(loadLeases());
      return Promise.all(loads).then(() => { if (secState.shareID) _shareRender(); });
    }

    function submitShare() {
      const id = secState.shareID;
      const input = document.getElementById('shareWith');
      const who = ((input && input.value) || '').trim();
      if (!id) return;
      if (!who) { _shareError('Name the person: the email they sign in with, or sub:<subject>.'); return; }
      const btn = document.getElementById('shareSubmitBtn');
      if (btn) btn.disabled = true;
      apiMethod('POST', '/api/secrets/' + encodeURIComponent(id) + '/shares', {with: who}).then(ok).then(d => {
        if (input) input.value = '';
        _shareError('');
        const name = (d && d.share && d.share.identity) || who;
        toast(d && d.added === false ? 'Already shared with ' + name : 'Shared with ' + name, 'ok');
        return _shareReload();
      }).catch(err => _shareError((err && err.message) || String(err)))
        .finally(() => { if (btn) btn.disabled = false; });
    }

    function stopSharing(identity) {
      const sec = _shareSecret();
      if (!sec || !identity) return;
      if (!confirm('Stop sharing "' + sec.name + '" with ' + identity + '?\n\nThe grants they made of it are revoked, ' +
          'and it is taken back from their running tasks: a container or Pod holding it is stopped.')) return;
      apiMethod('DELETE', '/api/secrets/' + encodeURIComponent(sec.id) + '/shares/' + encodeURIComponent(identity))
        .then(ok).then(d => {
          toast((d && d.note) || ('No longer shared with ' + identity), 'ok');
          return _shareReload();
        }).catch(err => toast('Stop sharing failed: ' + ((err && err.message) || String(err)), 'err'));
    }

    function giveBackShare(id) {
      const sec = secState.secrets.filter(x => x.id === id)[0];
      const me = secState.identity;
      if (!sec) return;
      if (!me) { toast('Could not tell who you are: reload the page and try again', 'err'); return; }
      if (!confirm('Give back "' + sec.name + '"?\n\nIt leaves your list, and the grants you made of it are revoked. ' +
          (sec.owner || 'Its owner') + ' can share it with you again.')) return;
      apiMethod('DELETE', '/api/secrets/' + encodeURIComponent(id) + '/shares/' + encodeURIComponent(me))
        .then(ok).then(d => {
          toast((d && d.note) || 'Given back', 'ok');
          return _shareReload();
        }).catch(err => toast('Give back failed: ' + ((err && err.message) || String(err)), 'err'));
    }

    // revokeGrant withdraws a grant. A secret grant is taken back from every
    // workload holding it at once (Task 20403), so the confirmation first asks
    // which workloads those are, and says which hold it in their environment.
    function revokeGrant(id) {
      const egress = String(id).indexOf('egress_') === 0;
      const preview = egress ? Promise.resolve(null)
        : api('/api/grants/' + encodeURIComponent(id) + '/holders').catch(() => null);
      return preview.then(p => {
        if (!confirm(_secGrantRevokePrompt(id, egress, p))) return;
        return apiMethod('DELETE', '/api/grants/' + encodeURIComponent(id)).then(ok).then(d => {
          _secRenderGrantRevocation(id, d);
          const state = (d && d.state) || 'revoked';
          toast((d && d.note) || 'Grant revoked', state === 'revoked' ? 'ok' : 'warn');
          loadGrants(); loadSecrets(); loadLeases();
        });
      }).catch(err => toast('Revoke failed: ' + ((err && err.message) || String(err)), 'err'));
    }

    // acknowledgeUnguarded records an administrator's decision that a kubeconfig
    // grant may reach a sandbox without the Kubernetes access monitor (Task
    // 20420). The reason is required: it is the decision's only record of why.
    function acknowledgeUnguarded(id) {
      const reason = prompt('Deliver grant ' + id + ' without the Kubernetes access monitor?\n\n' +
        'Without the monitor its namespaces are only the default kubectl uses, and its verbs are not ' +
        'checked at all: the sandbox holds the cluster credential and may do whatever its identity may. ' +
        'Your name, the time and your reason are recorded on the grant and in the audit trail.\n\n' +
        'Why is that acceptable here?');
      if (reason === null) return;
      if (!reason.trim()) { toast('A reason is required to acknowledge an unguarded grant', 'warn'); return; }
      return api('/api/grants/' + encodeURIComponent(id) + '/unguarded', {reason: reason.trim()}).then(ok).then(() => {
        toast('Acknowledged: grant ' + id + ' is delivered without the Kubernetes monitor', 'warn');
        loadGrants();
      }).catch(err => toast('Acknowledgement failed: ' + ((err && err.message) || String(err)), 'err'));
    }

    function withdrawUnguarded(id) {
      if (!confirm('Withdraw the unguarded acknowledgement on grant ' + id + '?\n\n' +
        'On a hub with no Kubernetes access monitor the grant is refused again from its next lease.')) return;
      return apiMethod('DELETE', '/api/grants/' + encodeURIComponent(id) + '/unguarded').then(ok).then(() => {
        toast('Acknowledgement withdrawn', 'ok');
        loadGrants();
      }).catch(err => toast('Withdrawal failed: ' + ((err && err.message) || String(err)), 'err'));
    }

    function _secGrantRevokePrompt(id, egress, p) {
      const head = 'Revoke grant ' + id + '?\n\n';
      if (egress) return head + 'Its live egress proxy sessions close at once.';
      const w = p && p.workloads;
      if (!w) {
        return head + 'It is taken back from every running workload holding it, at once. Which workloads ' +
          'hold it could not be checked.';
      }
      if (!w.length) return head + 'No running workload holds it; the next lease leaves it out.';
      let msg = head + w.length + ' running workload(s) hold it and give it back now: its files are removed ' +
        'and the git proxy and Kubernetes sessions it fed are closed. Each keeps its other grants.';
      const env = w.filter(x => x.in_environment);
      if (env.length) {
        const vars = {};
        env.forEach(x => (x.env_keys || []).forEach(k => { vars[k] = true; }));
        msg += '\n\n' + env.length + ' hold it in their environment (' + Object.keys(vars).sort().join(', ') +
          '), which no revocation takes out of a running process.';
        if (p.terminated) {
          msg += ' ' + p.terminated + ' of them, container or Kubernetes sandboxes, will be terminated: ' +
            'their runtime keeps a copy only removing the workload destroys.';
        }
        const left = env.length - (p.terminated || 0);
        if (left > 0) {
          msg += ' The other ' + left + ' keep their copy of the variable until they exit; ' +
            '"Revoke & kill" on their lease stops them.';
        }
      }
      const unknown = w.filter(x => !x.known).length;
      if (unknown) {
        msg += '\n\n' + unknown + ' were taken over from a hub process that stopped, so what they hold in ' +
          'their environment is not known here.';
      }
      return msg;
    }

    // _secRenderGrantRevocation shows what revoking a grant did, holder by holder.
    function _secRenderGrantRevocation(id, d) {
      const box = document.getElementById('secGrantRevokeResult');
      if (!box) return;
      const holders = [].concat((d && d.local) || [], (d && d.remote) || []);
      if (!d || (!holders.length && !d.note)) { box.style.display = 'none'; return; }
      const rows = holders.map(o => {
        const ack = o.ack || {};
        const did = [];
        if (ack.files_removed) did.push(ack.files_removed + ' file(s) removed');
        if (ack.env_scrubbed && ack.env_scrubbed.length) did.push('variables dropped from its copy: ' + ack.env_scrubbed.join(', '));
        if (ack.killed && ack.killed.length) did.push(ack.killed.length + ' workload(s) terminated');
        if (ack.eventual) did.push('files empty in the Pod at the kubelet\'s next sync');
        if (o.ack && !ack.known) did.push('not held there');
        if (o.widened) did.push(o.widened);
        if (o.error) did.push(o.error);
        const cls = o.state === 'revoked' ? 'ok' : (o.state === 'revoke_pending' ? 'kind' : 'warn');
        return '<tr><td>' + esc(o.executor_id || '—') + '</td><td class="audit-entity">' + esc(o.lease_id || '') +
          '</td><td><span class="sec-chip ' + cls + '">' + esc(o.state || '') + '</span></td><td>' +
          esc(did.join(' · ')) + '</td></tr>';
      }).join('');
      box.innerHTML = '<div><strong>Grant ' + esc(id) + '</strong>: ' + esc((d && d.note) || '') + '</div>' +
        (rows ? '<table class="audit-table" id="secGrantRevokeTable"><thead><tr><th>Holder</th><th>Lease</th>' +
          '<th>State</th><th>What it did</th></tr></thead><tbody>' + rows + '</tbody></table>' : '');
      box.style.display = '';
    }

    function revokeLease(id, action) {
      const kill = action === 'kill';
      const prompt = kill
        ? 'Revoke lease ' + id + ' and kill the tasks holding it?\n\n' +
          'Credential files are wiped, egress is dropped, and every task still using this lease is ' +
          'terminated (SIGTERM, then SIGKILL after 5s). Use this when the credential itself is ' +
          'compromised — an environment variable already handed to a running process cannot be taken ' +
          'back any other way.'
        : 'Revoke lease ' + id + '?\n\n' +
          'Credential files are wiped and egress allowlist entries are dropped on every executor holding ' +
          'this lease, now rather than at exit. The task keeps running and fails naturally on its next use. ' +
          'A variable already in a running process\'s own environment stays there — use "Revoke & kill" for that.';
      if (!confirm(prompt)) return;

      api('/api/leases/' + encodeURIComponent(id) + '/revoke', { action: kill ? 'kill' : 'scrub' }).then(ok).then(d => {
        // The server\'s note is the honest description of what landed, including
        // the partial cases. Preferring it over a fixed string is what keeps the
        // toast from claiming a guarantee an unreachable agent did not deliver.
        const state = (d && d.state) || 'revoked';
        toast((d && d.note) || 'Lease revoked and credentials wiped',
          state === 'revoked' ? 'ok' : 'warn');
        loadLeases();
      }).catch(err => toast('Revoke failed: ' + ((err && err.message) || String(err)), 'err'));
    }

    // ── store-a-secret modal ──

    const SEC_PAYLOAD_HINTS = {
      github_pat:   'The raw token, e.g. ghp_… or github_pat_…. Mint it with the narrowest scopes GitHub offers; the grant narrows which repositories cloop will use it for.',
      github_app:   'The App installation credential as JSON: {"app_id":…, "installation_id":…, "private_key":"-----BEGIN…"}.',
      kubeconfig:   'A full kubeconfig YAML document. Delivery rewrites it to contain only the granted contexts, with the granted namespace pinned on each.',
      registry:     'A docker config JSON, or "user:password". Delivery filters it to the granted registries.',
      env:          'A JSON object of key/value pairs, or a bare value delivered as one variable named after the secret.',
      egress_proxy: 'The proxy endpoint, e.g. http://user:pass@proxy.internal:3128.',
      local_repo:   'One name=/absolute/path per line, naming git repositories on the executor\u2019s host. Grants then select from it by name.',
      host_device:  'The host\u2019s device inventory: one name=/dev/path[:/dev/target][:mode] per line, where mode is r, rw (the default) or rwm. Grants then select from it by name.',
      host_interface: 'The host\u2019s interface inventory: one name=ifname[,target=eth1][,address=172.31.99.200/24][,gateway=\u2026][,mtu=\u2026] per line. Moving one into a sandbox takes it away from the executor for the life of the run, so never name the interface this host is reached on.',
      openrouter_api_key: 'Your OpenRouter API key (sk-or-v1-\u2026), from openrouter.ai/settings/keys. A run in a sandbox never receives it: the hub\u2019s model relay spends it there, and on the hub\u2019s own host only your own runs do.'
    };

    // The proxy-only credential's form (Task 20542) is a script of its own,
    // fetched the first time someone chooses the type; the page names it
    // nowhere, and its URL is filled in here by the hub (static.go).
    const EGRESSCRED_SRC = '{{asset:egresscred.js}}';
    function _secEgressForm() {
      if (!document.querySelector('meta[name="cloop-egresscred-src"]')) {
        const m = document.createElement('meta');
        m.setAttribute('name', 'cloop-egresscred-src');
        m.setAttribute('content', EGRESSCRED_SRC);
        document.head.appendChild(m);
      }
      return h.panel('egresscred');
    }
    // What the type select calls a kind: the proxy-only credential by what it
    // does, the rest by their names.
    const SEC_KIND_LABELS = {egress_credential: 'Injected by egress proxy', openrouter_api_key: 'OpenRouter API key'};

    function openSecretModal() {
      const kind = document.getElementById('secretKind');
      if (kind) {
        const kinds = secState.kinds.length ? secState.kinds
          : ['github_pat','github_app','kubeconfig','registry','env','egress_proxy','egress_credential'];
        kind.innerHTML = kinds.map(k => '<option value="' + esc(k) + '">' + esc(SEC_KIND_LABELS[k] || k) + '</option>').join('');
      }
      ['secretName','secretPayload'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.value = '';
      });
      const err = document.getElementById('secretError');
      if (err) err.style.display = 'none';
      // Nobody can own a personal secret on a hub without sign-on — the hub
      // refuses one — so there the choice is not offered and it is shared.
      const solo = !h.oidc();
      const mine = document.getElementById('secretOwnPersonal');
      const shared = document.getElementById('secretOwnShared');
      const group = document.getElementById('secretOwnershipGroup');
      if (mine) mine.checked = !solo;
      if (shared) shared.checked = solo;
      if (group) group.style.display = solo ? 'none' : '';
      onSecretKindChange();
      openOverlay('secret-overlay', {dismiss: closeSecretModal, focus: '#secretName'});
      _secApplyGating();
    }

    function closeSecretModal() {
      // Clear the payload on close as well as on open: leaving a typed credential
      // in a hidden DOM node is the browser-side version of leaving it in a
      // buffer, and this modal is the one place in the dashboard that holds one.
      const p = document.getElementById('secretPayload');
      if (p) p.value = '';
      // And whatever the proxy-only credential's form holds.
      if (secState.egressForm) secState.egressForm.clear();
      closeOverlay('secret-overlay');
    }

    function onSecretKindChange() {
      const kind = ((document.getElementById('secretKind') || {}).value) || '';
      const hint = document.getElementById('secretPayloadHint');
      if (hint) hint.textContent = SEC_PAYLOAD_HINTS[kind] || '';
      // A proxy-only credential is a form per scheme, not a payload box.
      const egress = kind === 'egress_credential';
      const group = document.getElementById('secretPayloadGroup');
      const box = document.getElementById('secretEgressBox');
      if (group) group.style.display = egress ? 'none' : '';
      if (!box) return;
      box.style.display = egress ? '' : 'none';
      if (!egress) return;
      if (!secState.egressForm) box.innerHTML = '<p class="sec-hint">Loading\u2026</p>';
      _secEgressForm().then(f => { secState.egressForm = f.show(box); }).catch(() => {
        box.innerHTML = '<p class="sec-hint" role="alert">This form did not load. Choose the type again to retry.</p>';
      });
    }

    function submitSecret() {
      const errEl = document.getElementById('secretError');
      const btn   = document.getElementById('secretSubmitBtn');
      // Default to personal when the shared radio is absent, which is what an
      // operator without secret.grant sees. Defaulting the other way would turn a
      // hidden control into a silent publication of the user's own credential.
      const sharedEl = document.getElementById('secretOwnShared');
      const body = {
        name:     ((document.getElementById('secretName') || {}).value || '').trim(),
        kind:     (document.getElementById('secretKind') || {}).value || '',
        payload:  (document.getElementById('secretPayload') || {}).value || '',
        personal: !(sharedEl && sharedEl.checked)
      };
      if (!body.name)    { _secFormError(errEl, 'A name is required.'); return; }
      if (body.kind === 'egress_credential') {
        // The document is built from the scheme's fields, and travels once,
        // in this request.
        if (!secState.egressForm) { _secFormError(errEl, 'The form has not loaded yet.'); return; }
        const r = secState.egressForm.collect();
        if (r.error) { _secFormError(errEl, r.error); return; }
        body.payload = JSON.stringify(r.doc);
      }
      if (!body.payload) { _secFormError(errEl, 'A payload is required.'); return; }
      if (errEl) errEl.style.display = 'none';
      if (btn) btn.disabled = true;

      api('/api/secrets', body).then(ok).then(() => {
        if (btn) btn.disabled = false;
        closeSecretModal();
        toast(body.kind === 'egress_credential' ? 'Stored. Bind it to a project from its Overview.' : 'Secret stored', 'ok');
        loadSecrets();
      }).catch(err => {
        if (btn) btn.disabled = false;
        _secFormError(errEl, (err && err.message) || String(err));
      });
    }

    function _secFormError(el, msg) {
      if (!el) { toast(msg, 'err'); return; }
      el.textContent = msg;
      el.style.display = 'block';
    }

    // ── grant wizard ──

    // SEC_KIND_FIELDSET names the constraint fieldset a kind reveals, without the
    // form's own prefix: the grant wizard renders it as `grantSet-github` and the
    // access-request form (Task 20271) as `requestSet-github`. One mapping with two
    // readers rather than two mappings, because the alternative is two forms that
    // quietly come to disagree about which allowlist belongs to which kind — and
    // the one that is wrong is the one nobody opened this week.
    const SEC_KIND_FIELDSET = {
      github_pat:   'github',
      github_app:   'github',
      kubeconfig:   'kubeconfig',
      registry:     'registry',
      env:          'env',
      egress_proxy: 'egressproxy',
      local_repo:   'localrepo',
      host_device:  'hostdevice',
      host_interface: 'hostinterface',
      egress:       'egress'
    };

    // SEC_KIND_CONSTRAINTS maps a kind to the allowlist dimensions it takes, as
    // [body field, input id suffix] pairs — the same shape both POST /api/grants
    // and POST /api/grant-requests accept.
    //
    // `egress` is absent on purpose: it is the hub's own connection rather than a
    // stored secret, its quota/port/CIDR fields have no counterpart in an access
    // request, and there is nothing to ask for because nothing was sealed. It stays
    // handled inline in submitGrant.
    const SEC_KIND_CONSTRAINTS = {
      github_pat:   [['repos','Repos'], ['permissions','Permissions'], ['branches','Branches']],
      github_app:   [['repos','Repos'], ['permissions','Permissions'], ['branches','Branches']],
      kubeconfig:   [['contexts','Contexts'], ['namespaces','Namespaces']],
      registry:     [['registries','Registries']],
      env:          [['env_keys','EnvKeys']],
      egress_proxy: [['hosts','ProxyHosts']],
      local_repo:   [['repos','LocalRepos']],
      host_device:  [['devices','Devices']],
      host_interface: [['interfaces','Interfaces']]
    };

    // SEC_KIND_WRITABLE are the kinds whose grant can be widened to read-write.
    // The broker rejects `writable` on any other kind, so sending it would turn a
    // request that is merely over-specified into one that cannot be filed at all.
    const SEC_KIND_WRITABLE = {local_repo: true, host_device: true};

    // _secReadConstraints copies one kind's allowlist fields out of a prefixed
    // input group ('grant' or 'request') into an outgoing body.
    function _secReadConstraints(prefix, kind, body) {
      (SEC_KIND_CONSTRAINTS[kind] || []).forEach(f => { body[f[0]] = _secList(prefix + f[1]); });
      return body;
    }

    // _secShowKindSet reveals the one fieldset belonging to kind inside a form and
    // hides the rest. An unknown kind reveals nothing rather than falling back to
    // a neighbour's fieldset, which would invite an allowlist that gates nothing.
    function _secShowKindSet(overlayID, prefix, kind) {
      document.querySelectorAll('#' + overlayID + ' .sec-kindset').forEach(el => el.classList.remove('on'));
      const stem = SEC_KIND_FIELDSET[kind] || '';
      const set = stem ? document.getElementById(prefix + 'Set-' + stem) : null;
      if (set) set.classList.add('on');
    }

    // SEC_GRANT_KINDS says whether a kind needs a stored secret and which broker
    // creates it. The fieldset it reveals comes from SEC_KIND_FIELDSET above.
    const SEC_GRANT_KINDS = {
      github_pat:   {secret:true,  source:'secret'},
      github_app:   {secret:true,  source:'secret'},
      kubeconfig:   {secret:true,  source:'secret'},
      registry:     {secret:true,  source:'secret'},
      env:          {secret:true,  source:'secret'},
      egress_proxy: {secret:true,  source:'secret'},
      local_repo:   {secret:true,  source:'secret'},
      host_device:  {secret:true,  source:'secret'},
      host_interface: {secret:true, source:'secret'},
      egress:       {secret:false, source:'egress'}
    };

    function openGrantModal() {
      const err = document.getElementById('grantError');
      if (err) err.style.display = 'none';
      ['grantRepos','grantPermissions','grantBranches','grantContexts','grantNamespaces','grantVerbs','grantHosts',
       'grantCIDRs','grantPorts','grantMethods','grantMaxUp','grantMaxDown','grantSessionTTL',
       'grantRegistries','grantEnvKeys','grantProxyHosts','grantScope','grantSubject',
       'grantLocalRepos','grantDevices','grantInterfaces'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.value = '';
      });
      onGrantKindChange();
      const matches = document.getElementById('grantSubjectMatches');
      if (matches) matches.innerHTML = '';
      openOverlay('grant-overlay', {dismiss: closeGrantModal, focus: '#grantSubject'});
      _secApplyGating();
    }

    // previewGrantSubject says, as the subject is typed, which executors a
    // label selector reaches now, or why the subject would be refused (Task
    // 20432). Debounced, and the answer to the latest keystroke wins.
    let _secSubjectTimer = 0;
    let _secSubjectSeq = 0;
    function previewGrantSubject() {
      clearTimeout(_secSubjectTimer);
      _secSubjectTimer = setTimeout(_secPreviewSubject, 250);
    }

    function _secPreviewSubject() {
      const out = document.getElementById('grantSubjectMatches');
      const input = document.getElementById('grantSubject');
      if (!out || !input) return;
      const subject = (input.value || '').trim();
      const seq = ++_secSubjectSeq;
      if (!subject) { out.innerHTML = ''; return; }
      api('/api/grants/matches?subject=' + encodeURIComponent(subject)).then(d => {
        if (seq !== _secSubjectSeq) return;
        d = d || {};
        if (d.error) {
          const msg = typeof d.error === 'string' ? d.error : (d.error.message || 'not a subject');
          out.innerHTML = '<div class="sec-hint sec-label-matches">' + esc(msg) + '</div>';
          return;
        }
        out.innerHTML = _secLabelMatches(d.matches);
      }).catch(() => { if (seq === _secSubjectSeq) out.innerHTML = ''; });
    }

    function closeGrantModal() {
      closeOverlay('grant-overlay');
    }

    function onGrantKindChange() {
      const kind = ((document.getElementById('grantKind') || {}).value) || 'github_pat';
      const spec = SEC_GRANT_KINDS[kind] || SEC_GRANT_KINDS.github_pat;

      _secShowKindSet('grant-overlay', 'grant', kind);
      // writable has its own fieldset for the reason the request form's does: it
      // applies to two kinds rather than one, so it cannot live inside either
      // kind's own block.
      const wrSet = document.getElementById('grantSet-writable');
      if (wrSet) wrSet.classList.toggle('on', !!SEC_KIND_WRITABLE[kind]);
      const wr = document.getElementById('grantWritable');
      if (wr && !SEC_KIND_WRITABLE[kind]) wr.checked = false;

      // The secret picker offers only secrets of the chosen kind: a kubeconfig
      // grant against a PAT is rejected by the broker anyway, and offering it
      // would turn a type error into a support question.
      const group = document.getElementById('grantSecretGroup');
      const sel   = document.getElementById('grantSecret');
      const hint  = document.getElementById('grantSecretHint');
      if (group) group.style.display = spec.secret ? '' : 'none';
      if (spec.secret && sel) {
        const matching = secState.secrets.filter(s => s.kind === kind);
        sel.innerHTML = matching.length
          ? matching.map(s => '<option value="' + esc(s.id) + '">' + esc(s.name) + '</option>').join('')
          : '<option value="">— no ' + esc(kind) + ' secret stored —</option>';
        if (hint) {
          hint.textContent = matching.length ? ''
            : 'Store a secret of kind "' + kind + '" first — a grant points at one.';
        }
      } else if (hint) {
        hint.textContent = 'Egress grants lease the hub’s own Internet connection and need no stored secret.';
      }
    }

    // _secList splits a comma-or-whitespace separated field into a clean list.
    function _secList(id) {
      const raw = ((document.getElementById(id) || {}).value) || '';
      return raw.split(',').map(v => v.trim()).filter(v => v !== '');
    }

    // _secParseBytes accepts the CLI's quota syntax (100m, 2g) as well as a bare
    // byte count, so the two interfaces take the same input.
    function _secParseBytes(id) {
      const raw = (((document.getElementById(id) || {}).value) || '').trim().toLowerCase();
      if (!raw) return 0;
      const m = /^([0-9]+(?:\.[0-9]+)?)\s*([kmgt]?)b?$/.exec(raw);
      if (!m) return NaN;
      const mult = {'':1, k:1024, m:1048576, g:1073741824, t:1099511627776}[m[2]];
      return Math.round(parseFloat(m[1]) * mult);
    }

    function submitGrant() {
      const errEl = document.getElementById('grantError');
      const btn   = document.getElementById('grantSubmitBtn');
      const kind  = ((document.getElementById('grantKind') || {}).value) || 'github_pat';
      const spec  = SEC_GRANT_KINDS[kind] || SEC_GRANT_KINDS.github_pat;

      const body = {
        source:      spec.source,
        subject:     (((document.getElementById('grantSubject') || {}).value) || '').trim(),
        scope:       (((document.getElementById('grantScope') || {}).value) || '').trim(),
        ttl_minutes: parseInt(((document.getElementById('grantTTL') || {}).value) || '1440', 10)
      };
      if (!body.subject) { _secFormError(errEl, 'A subject is required — a grant with no subject would match nothing.'); return; }

      if (spec.secret) {
        body.secret_ref = ((document.getElementById('grantSecret') || {}).value) || '';
        if (!body.secret_ref) { _secFormError(errEl, 'Store a secret of this kind first, then grant it.'); return; }
      }

      if (kind !== 'egress') {
        _secReadConstraints('grant', kind, body);
        // Verbs stay out of SEC_KIND_CONSTRAINTS for the same reason egress's
        // dimensions do: that table is shared with the access-request form, whose
        // body has no verbs field. An entry there would let an asker type
        // `create` into a request that files without it, and the approval would
        // read as granting a write it never carried.
        if (kind === 'kubeconfig') body.verbs = _secList('grantVerbs');
        // Only for the kinds that take it: the broker rejects `writable` on any
        // other kind, so sending it unconditionally would make every grant
        // unfileable rather than merely over-specified.
        if (SEC_KIND_WRITABLE[kind]) {
          body.writable = !!((document.getElementById('grantWritable') || {}).checked);
        }
      } else {
        body.hosts = _secList('grantHosts');
        body.cidrs = _secList('grantCIDRs');
        body.ports = _secList('grantPorts').map(p => parseInt(p, 10)).filter(p => !isNaN(p));
        const up = _secParseBytes('grantMaxUp');
        const down = _secParseBytes('grantMaxDown');
        if (isNaN(up) || isNaN(down)) { _secFormError(errEl, 'Quotas must look like 100m, 2g, or a byte count.'); return; }
        body.max_bytes_up = up;
        body.max_bytes_down = down;
        const sttl = parseInt(((document.getElementById('grantSessionTTL') || {}).value) || '0', 10);
        if (sttl > 0) body.session_ttl_minutes = sttl;
      }

      if (errEl) errEl.style.display = 'none';
      if (btn) btn.disabled = true;
      api('/api/grants', body).then(ok).then(() => {
        if (btn) btn.disabled = false;
        closeGrantModal();
        toast('Grant created', 'ok');
        loadGrants(); loadSecrets();
      }).catch(err => {
        if (btn) btn.disabled = false;
        _secFormError(errEl, (err && err.message) || String(err));
      });
    }


    // ── Access requests (Task 20271) ────────────────────────────────────────────
    //
    // The other direction through the same broker. Everything above this line is
    // somebody handing out authority; this is somebody asking for it, so that the
    // ask has a record with a deadline on it instead of living in a chat window.
    //
    // Four rules this panel deliberately does not re-derive, because the server has
    // already decided them and a second copy would be the one that drifts:
    //
    //	decidable  — false for the caller's own request even when they hold
    //	             secret.grant, because the broker refuses self-approval. A
    //	             button rendered from a client-side guess would always fail.
    //	mine       — who may withdraw.
    //	the list   — already scoped: a caller who cannot decide is sent only their
    //	             own requests, so there is nothing left to filter out here.
    //	the TTL    — an approver may narrow but never widen; the broker clamps.
    //
    // Free text is the new surface this section adds — a justification and a
    // decision note, both typed by one user and read by another — so both go
    // through esc() on the way into the table, and neither is ever interpolated
    // into an attribute that carries code.
    const reqState = {
      requests: [],
      pending: 0,
      canDecide: false,
      actor: '',
      // uses caches GET /api/grant-requests/{id}/uses per request. The countdown
      // ticker re-renders this table every second, and re-fetching on each tick
      // would be a poll wearing an expansion panel's clothes.
      uses: {},
      open: {},     // request id → its "what did this do" row is expanded
      decide: null  // {id, action} while the decision modal is open
    };

    // _reqURL builds a sub-resource path: withdraw, approve, deny, uses.
    //
    // The separator is concatenated rather than left on the end of the base
    // literal, deliberately. The route-drift gate in frontend_test.go reads URL
    // literals out of the bundle and truncates each at its first interpolation; a
    // base ending in a slash would therefore be recorded as a two-segment path that
    // no route serves, and the gate would fail on a call that is perfectly correct.
    // Keeping the base whole records it as the collection route it belongs to.
    function _reqURL(id, action) {
      return '/api/grant-requests' + '/' + encodeURIComponent(id) + '/' + action;
    }

    function loadGrantRequests() {
      const sel = document.getElementById('secRequestsFilter');
      const state = (sel && sel.value) || '';
      return api('/api/grant-requests' + (state ? '?state=' + encodeURIComponent(state) : '')).then(d => {
        d = d || {};
        reqState.requests  = Array.isArray(d.requests) ? d.requests : [];
        reqState.pending   = Number(d.pending_count) || 0;
        reqState.canDecide = !!d.can_decide;
        reqState.actor     = d.actor || '';
        _reqRender();
        return d;
      }).catch(err => _secFail('secRequestsEmpty', 'secRequestsTable', err, 'access requests'));
    }

    // _reqClamp shortens free text for a table cell. The full string still rides
    // along in the title attribute, so clamping hides nothing — it only stops one
    // four-kilobyte justification from owning the whole page.
    function _reqClamp(s, max) {
      s = String(s ?? '');
      return s.length > max ? s.slice(0, max - 1) + '…' : s;
    }

    function _reqRender() {
      const body  = document.getElementById('secRequestsBody');
      const table = document.getElementById('secRequestsTable');
      const empty = document.getElementById('secRequestsEmpty');
      const count = document.getElementById('secRequestsCount');
      if (!body) return;

      const rows = reqState.requests;
      if (count) {
        count.textContent = rows.length
          ? '(' + (reqState.pending ? reqState.pending + ' pending / ' : '') + rows.length + ')'
          : '';
      }
      if (!rows.length) {
        if (table) table.style.display = 'none';
        if (empty) {
          empty.style.display = '';
          // Naming the filter matters: "no access requests" under a state filter
          // reads as "the queue is empty" when the queue may be full of another
          // state, which is how an approver misses a pending row.
          const state = ((document.getElementById('secRequestsFilter') || {}).value) || '';
          empty.textContent = state
            ? 'No ' + state + ' requests.'
            : (reqState.canDecide
                ? 'No access requests. Nothing is waiting on you.'
                : 'You have no access requests. Ask for a credential here and the ask gets a deadline, a reviewer, and an audit row.');
        }
        body.innerHTML = '';
        _secApplyGating();
        return;
      }
      if (empty) empty.style.display = 'none';
      if (table) table.style.display = '';

      const now = Date.now();
      body.innerHTML = rows.map(r => _reqRow(r, now)).join('');

      body.querySelectorAll('[data-req-approve]').forEach(btn => {
        btn.addEventListener('click', () => approveRequest(btn.getAttribute('data-req-approve')));
      });
      body.querySelectorAll('[data-req-deny]').forEach(btn => {
        btn.addEventListener('click', () => denyRequest(btn.getAttribute('data-req-deny')));
      });
      body.querySelectorAll('[data-req-withdraw]').forEach(btn => {
        btn.addEventListener('click', () => withdrawRequest(btn.getAttribute('data-req-withdraw')));
      });
      body.querySelectorAll('[data-req-uses]').forEach(btn => {
        btn.addEventListener('click', () => toggleRequestUses(btn.getAttribute('data-req-uses')));
      });
      body.querySelectorAll('[data-req-audit]').forEach(btn => {
        btn.addEventListener('click', () => secretsAuditFor('grant', btn.getAttribute('data-req-audit')));
      });
      _secApplyGating();
    }

    // _reqDeadlineCell is the countdown a pending request is racing.
    //
    // It is rendered from expires_at rather than from the server's
    // expires_in_seconds so the ticker can move it without a round trip, and it is
    // allowed to reach "deadline passed": expiry is applied by a sweep, so there is
    // a real window in which a row is past its deadline and still pending. Showing
    // that honestly is the difference between a queue an approver trusts and one
    // that appears to hold rows open forever.
    function _reqDeadlineCell(r, now) {
      if (r.state !== 'pending') {
        if (!r.decided_at) return '<span class="sec-count">—</span>';
        return '<span class="audit-time">' + esc(_secFmtTime(r.decided_at)) + '</span>' +
          (r.decided_by ? '<br><span class="sec-count">by ' + esc(r.decided_by) + '</span>' : '');
      }
      let remaining = Number(r.expires_in_seconds) || 0;
      if (r.expires_at) {
        remaining = Math.floor((new Date(r.expires_at).getTime() - now) / 1000);
      }
      if (remaining <= 0) {
        return '<span class="sec-ttl gone" title="The decision window has closed. A sweep moves it to expired; until then it is still listed as pending.">deadline passed</span>';
      }
      return '<span class="' + _secTTLClass(remaining) + '">' + esc(_secFmtDuration(remaining)) + '</span>' +
        '<br><span class="sec-count">to decide</span>';
    }

    // _reqWantsCell shows the lifetime asked for and, once approved, the one
    // actually issued. Both, because an approver narrowing a 30-day ask to 4 hours
    // is the behaviour this whole feature exists to make ordinary, and a panel that
    // printed only the ask would render that indistinguishable from waving it
    // through.
    function _reqWantsCell(r) {
      const asked = (Number(r.ttl_minutes) || 0) * 60;
      let html = '<span class="sec-ttl">' + esc(_secFmtDuration(asked)) + '</span>';
      if (r.state !== 'approved' || !r.grant_expires_at) return html;
      const from = r.decided_at ? new Date(r.decided_at).getTime() : 0;
      const issued = from ? Math.floor((new Date(r.grant_expires_at).getTime() - from) / 1000) : 0;
      if (issued > 0 && issued < asked - 60) {
        html += '<br><span class="sec-chip warn" title="The approver issued a shorter grant than was asked for.">' +
          esc(_secFmtDuration(issued)) + ' issued</span>';
      }
      html += '<br><span class="sec-count">until ' + esc(_secFmtTime(r.grant_expires_at)) + '</span>';
      return html;
    }

    function _reqRow(r, now) {
      const id = String(r.id || '');
      const pending = r.state === 'pending';

      const why = '<div title="' + esc(r.justification || '') + '">' +
          esc(_reqClamp(r.justification, 160)) + '</div>' +
        (r.decision_note
          ? '<div class="sec-count" style="margin-top:4px" title="' + esc(r.decision_note) + '">decision: ' +
              esc(_reqClamp(r.decision_note, 160)) + '</div>'
          : '');

      const actions =
        (r.decidable
          ? '<button class="btn" data-global-perm="secret.grant" data-req-approve="' + esc(id) + '">Approve</button>' +
            '<button class="btn danger" data-global-perm="secret.grant" data-req-deny="' + esc(id) + '">Deny</button>'
          : '') +
        (r.mine && pending
          ? '<button class="btn" data-global-perm="secret.request" data-req-withdraw="' + esc(id) + '">Withdraw</button>'
          : '') +
        (r.state === 'approved'
          ? '<button class="btn" data-global-perm="secret.grant" data-perm-hide data-req-uses="' + esc(id) + '">' +
              (reqState.open[id] ? 'Hide uses' : 'What did this do?') + '</button>'
          : '') +
        '<button class="btn" data-global-perm="audit.read" data-perm-hide data-req-audit="' + esc(id) + '">Audit</button>';

      let html = '<tr>' +
        '<td class="audit-entity"><strong>' + esc(r.requested_by || '—') + '</strong>' +
          (r.mine ? ' <span class="sec-chip">you</span>' : '') + '</td>' +
        '<td>' + esc(r.secret_name || r.secret_id || '—') +
          (r.kind ? '<br><span class="sec-chip kind">' + esc(r.kind) + '</span>' : '') + '</td>' +
        '<td class="audit-entity">' + esc(r.subject || '') +
          (r.scope ? ' <span class="sec-chip">' + esc(r.scope) + '</span>' : '') + '</td>' +
        '<td class="sec-hide-sm">' + (r.constraints
          ? '<span class="sec-chip">' + esc(r.constraints) + '</span>'
          : '<span class="sec-count">none</span>') + '</td>' +
        '<td>' + _reqWantsCell(r) + '</td>' +
        '<td class="sec-hide-sm">' + why + '</td>' +
        '<td><span class="sec-status ' + esc(r.state || '') + '">' + esc(r.state || '') + '</span></td>' +
        '<td>' + _reqDeadlineCell(r, now) + '</td>' +
        '<td><div class="sec-actions">' + actions + '</div></td>' +
      '</tr>';

      if (reqState.open[id]) {
        html += '<tr><td colspan="9">' + _reqUsesCell(id, r) + '</td></tr>';
      }
      return html;
    }

    // _reqUsesCell answers "what did approving this actually do".
    //
    // An approval mints authority; only the leases say whether anything ever
    // redeemed it. Three outcomes are distinguished rather than collapsed, because
    // they lead to different next decisions: not yet read, nothing ever used it,
    // and here is exactly what did. The middle one is a finding — an ask that was
    // wider than the work needed — so it is worded as one.
    function _reqUsesCell(id, r) {
      const uses = reqState.uses[id];
      if (uses === undefined) return '<p class="sec-hint">Reading the lease history&hellip;</p>';
      if (typeof uses === 'string') {
        return '<p class="sec-hint">Could not read the lease history: ' + esc(uses) + '</p>';
      }
      if (!uses.length) {
        return '<p class="sec-hint">Grant <code>' + esc(r.grant_id || '') + '</code> has never been leased. ' +
          'Nothing has used this credential — if that is still true when it expires, the ask was wider than the work needed.</p>';
      }
      const rows = uses.map(u => {
        const first = u.first_seen ? new Date(u.first_seen).getTime() : 0;
        const last  = u.last_seen ? new Date(u.last_seen).getTime() : 0;
        const held  = (first && last && last > first) ? Math.floor((last - first) / 1000) : 0;
        return '<tr>' +
          '<td class="sec-fp">' + esc(u.lease_id || '—') + '</td>' +
          '<td>' + esc(u.executor_id || '—') + '</td>' +
          '<td class="audit-entity">' + esc(u.project_id || '—') + '</td>' +
          // task_id is 0 both for "no task" and for "not attributed", so the
          // server sends the discriminator rather than making the panel guess.
          '<td>' + (u.attributed
            ? 'task #' + esc(String(u.task_id))
            : '<span class="sec-count" title="The lease was issued for a whole project run, so no single task can be named.">project run (not task-scoped)</span>') + '</td>' +
          '<td class="audit-time">' + esc(_secFmtTime(u.first_seen)) + '</td>' +
          '<td class="sec-ttl">' + esc(held ? _secFmtDuration(held) : '—') + '</td>' +
        '</tr>';
      }).join('');
      return '<div class="sec-subtitle" style="margin-bottom:4px">What this grant did ' +
          '<span class="sec-count">' + uses.length + ' lease' + (uses.length === 1 ? '' : 's') + '</span></div>' +
        '<table class="audit-table"><thead><tr>' +
          '<th style="width:190px">Lease</th><th style="width:150px">Executor</th>' +
          '<th style="width:170px">Project</th><th style="width:200px">Attributed to</th>' +
          '<th style="width:170px">First seen</th><th style="width:100px">Held for</th>' +
        '</tr></thead><tbody>' + rows + '</tbody></table>';
    }

    function toggleRequestUses(id) {
      if (reqState.open[id]) { delete reqState.open[id]; _reqRender(); return; }
      reqState.open[id] = true;
      if (reqState.uses[id] !== undefined) { _reqRender(); return; }
      _reqRender(); // paints the "reading…" line before the round trip
      api(_reqURL(id, 'uses')).then(d => {
        reqState.uses[id] = Array.isArray(d && d.uses) ? d.uses : [];
        _reqRender();
      }).catch(err => {
        reqState.uses[id] = (err && err.message) ? String(err.message) : String(err);
        _reqRender();
      });
    }

    // ── file a request ──

    // _secCatalog resolves the name-and-kind list the request form's picker needs.
    //
    // A maintainer already has it: loadSecrets() populated secState.secrets from
    // GET /api/secrets. An operator does not and must not — that route is
    // maintainer-only because the full inventory (fingerprints, grant counts,
    // metadata) is reconnaissance — so they fetch GET /api/secrets/catalog, which
    // publishes an id, a name and a kind and nothing else.
    //
    // Resolved per open rather than cached, because a secret minted since the page
    // loaded is exactly the one somebody is about to ask for.
    function _secCatalog() {
      if (secState.secrets && secState.secrets.length) {
        return Promise.resolve(secState.secrets);
      }
      return api('/api/secrets/catalog')
        .then(d => (d && Array.isArray(d.secrets)) ? d.secrets : [])
        .catch(() => []);
    }

    function openRequestModal() {
      const sel = document.getElementById('requestSecret');
      // Every stored secret, not one kind's worth: the request form's whole job is
      // that the asker does not already know which credential exists, so the chosen
      // secret decides the kind rather than the other way round.
      _secCatalog().then(list => {
        secState.catalog = list;
        if (!sel) return;
        sel.innerHTML = list.length
          ? list.map(s =>
              '<option value="' + esc(s.id) + '">' + esc(s.name || s.id) + ' — ' + esc(s.kind || '') + '</option>').join('')
          : '<option value="">— no secrets stored on this hub —</option>';
        // The kind-specific constraint fields follow the selection, so they can
        // only be drawn once the list has arrived.
        onRequestSecretChange();
      });
      ['requestSubject','requestScope','requestJustification','requestRepos','requestPermissions','requestBranches',
       'requestContexts','requestNamespaces','requestRegistries','requestEnvKeys','requestProxyHosts',
       'requestLocalRepos','requestDevices','requestInterfaces'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.value = '';
      });
      const wr = document.getElementById('requestWritable');
      if (wr) wr.checked = false;
      const err = document.getElementById('requestError');
      if (err) err.style.display = 'none';
      openOverlay('request-overlay', {dismiss: closeRequestModal, focus: '#requestSubject'});
      _secApplyGating();
    }

    function closeRequestModal() {
      closeOverlay('request-overlay');
    }

    // _reqKindOf resolves the kind of the secret a request names. The kind decides
    // which allowlist the broker will demand, so it comes from the stored secret
    // rather than from a second picker the asker could set inconsistently.
    function _reqKindOf(secretID) {
      // secState.catalog is whatever the picker was built from: the full secret
      // list for a maintainer, the name-and-kind catalogue for an operator. Reading
      // secState.secrets directly would resolve every kind to '' for an operator —
      // whose GET /api/secrets is refused — so the form would ask for no allowlist
      // and the broker would reject the request at the very last step.
      const list = (secState.catalog && secState.catalog.length)
        ? secState.catalog : (secState.secrets || []);
      const s = list.filter(x => x.id === secretID)[0];
      return (s && s.kind) || '';
    }

    function onRequestSecretChange() {
      const kind = _reqKindOf(((document.getElementById('requestSecret') || {}).value) || '');
      _secShowKindSet('request-overlay', 'request', kind);
      // writable is its own fieldset because it applies to two kinds rather than
      // one, so it cannot live inside either kind's own block.
      const wrSet = document.getElementById('requestSet-writable');
      if (wrSet) wrSet.classList.toggle('on', !!SEC_KIND_WRITABLE[kind]);
      const hint = document.getElementById('requestKindHint');
      if (hint) {
        hint.textContent = kind
          ? 'A ' + kind + ' grant is scoped by the allowlist below. Ask for the narrowest one that does the job — a reviewer can shorten the lifetime, but widening means filing again.'
          : 'Store a secret first: a request names a credential that already exists, it cannot ask for one to be created.';
      }
    }

    function submitRequest() {
      const errEl = document.getElementById('requestError');
      const btn   = document.getElementById('requestSubmitBtn');
      const secretID = ((document.getElementById('requestSecret') || {}).value) || '';
      const kind = _reqKindOf(secretID);

      const body = {
        secret_ref:    secretID,
        subject:       (((document.getElementById('requestSubject') || {}).value) || '').trim(),
        scope:         (((document.getElementById('requestScope') || {}).value) || '').trim(),
        ttl_minutes:   parseInt(((document.getElementById('requestTTL') || {}).value) || '1440', 10),
        wait_minutes:  parseInt(((document.getElementById('requestWait') || {}).value) || '4320', 10),
        justification: (((document.getElementById('requestJustification') || {}).value) || '').trim()
      };
      if (!body.secret_ref) {
        _secFormError(errEl, 'Pick a secret. A request names a credential that already exists.');
        return;
      }
      if (!body.subject) {
        _secFormError(errEl, 'A subject is required — a grant with no subject would match nothing.');
        return;
      }
      if (!body.justification) {
        _secFormError(errEl, 'A justification is required. The reviewer is deciding whether this credential should exist for you, and an ask with no stated reason can only be rubber-stamped.');
        return;
      }
      _secReadConstraints('request', kind, body);
      if (SEC_KIND_WRITABLE[kind]) {
        body.writable = !!((document.getElementById('requestWritable') || {}).checked);
      }

      if (errEl) errEl.style.display = 'none';
      if (btn) btn.disabled = true;
      api('/api/grant-requests', body).then(ok).then(() => {
        if (btn) btn.disabled = false;
        closeRequestModal();
        toast('Request filed — a maintainer has to approve it', 'ok');
        loadGrantRequests();
      }).catch(err => {
        if (btn) btn.disabled = false;
        _secFormError(errEl, (err && err.message) || String(err));
      });
    }

    function withdrawRequest(id) {
      const r = reqState.requests.filter(x => x.id === id)[0];
      const what = (r && (r.secret_name || r.secret_id)) || id;
      if (!confirm('Withdraw your request for "' + what + '"?\n\nIt stops waiting for a decision. Nothing was granted, so nothing is revoked — file a new one if you still need it.')) return;
      api(_reqURL(id, 'withdraw'), {}).then(ok).then(() => {
        toast('Request withdrawn', 'ok');
        loadGrantRequests();
      }).catch(err => toast('Withdraw failed: ' + ((err && err.message) || String(err)), 'err'));
    }

    // ── decide a request ──

    function approveRequest(id) { _reqOpenDecision(id, 'approve'); }
    function denyRequest(id) { _reqOpenDecision(id, 'deny'); }

    // reviewRequest is where the approvals inbox sends an approver (Task
    // 20427): the queue read afresh with no state filter — a filtered list
    // would not hold the pending row — then the decision dialog for it.
    function reviewRequest(id, action) {
      const sel = document.getElementById('secRequestsFilter');
      if (sel) sel.value = '';
      return loadGrantRequests().then(() => _reqOpenDecision(id, action === 'deny' ? 'deny' : 'approve'));
    }

    function _reqOpenDecision(id, action) {
      const r = reqState.requests.filter(x => x.id === id)[0];
      if (!r) { toast('That request is no longer in the list — refresh', 'err'); return; }
      reqState.decide = {id: id, action: action};

      const title = document.getElementById('requestDecideTitle');
      if (title) title.textContent = (action === 'approve' ? 'Approve request' : 'Deny request');

      // The summary is the whole point of the modal: a decision made without
      // reading the ask is the thing this feature was built to stop being normal.
      const sum = document.getElementById('requestDecideSummary');
      if (sum) {
        sum.innerHTML =
          '<div><strong>' + esc(r.requested_by || '') + '</strong> asks for <strong>' +
            esc(r.secret_name || r.secret_id || '') + '</strong>' +
            (r.kind ? ' <span class="sec-chip kind">' + esc(r.kind) + '</span>' : '') + '</div>' +
          '<div style="margin-top:4px"><span class="sec-count">for</span> ' + esc(r.subject || '') +
            (r.scope ? ' <span class="sec-chip">' + esc(r.scope) + '</span>' : '') + '</div>' +
          '<div style="margin-top:4px"><span class="sec-count">allowlist</span> ' +
            esc(r.constraints || 'none') + '</div>' +
          '<div style="margin-top:4px"><span class="sec-count">asked for</span> ' +
            esc(_secFmtDuration((Number(r.ttl_minutes) || 0) * 60)) + '</div>' +
          '<div style="margin-top:8px;white-space:pre-wrap">' + esc(r.justification || '') + '</div>';
      }

      const ttlGroup = document.getElementById('requestDecideTTLGroup');
      if (ttlGroup) ttlGroup.style.display = (action === 'approve') ? '' : 'none';
      const ttl = document.getElementById('requestDecideTTL');
      if (ttl) ttl.value = '0';
      const note = document.getElementById('requestDecideNote');
      if (note) note.value = '';
      const noteHint = document.getElementById('requestDecideNoteHint');
      if (noteHint) {
        noteHint.textContent = (action === 'approve')
          ? 'Optional. Recorded on the grant and read back during review.'
          : 'Required. The requester sees this and it is the only thing that tells them what to ask for instead.';
      }
      const btn = document.getElementById('requestDecideSubmitBtn');
      if (btn) {
        btn.textContent = (action === 'approve') ? 'Approve and mint the grant' : 'Deny';
        btn.className = 'btn ' + (action === 'approve' ? 'primary' : 'danger');
        btn.disabled = false;
      }
      const err = document.getElementById('requestDecideError');
      if (err) err.style.display = 'none';

      openOverlay('request-decide-overlay', {dismiss: closeRequestDecideModal, focus: note});
      _secApplyGating();
    }

    function closeRequestDecideModal() {
      reqState.decide = null;
      closeOverlay('request-decide-overlay');
    }

    function submitDecision() {
      const d = reqState.decide;
      if (!d) { closeRequestDecideModal(); return; }
      const errEl = document.getElementById('requestDecideError');
      const btn   = document.getElementById('requestDecideSubmitBtn');
      const note  = (((document.getElementById('requestDecideNote') || {}).value) || '').trim();

      // Refused here as well as in the broker. The server's 400 would be correct
      // and useless: it arrives after the modal has closed over the text the
      // approver would have had to retype.
      if (d.action === 'deny' && !note) {
        _secFormError(errEl, 'A denial needs a reason. It is the only thing the requester gets back, and without it they can only ask again identically.');
        return;
      }

      const body = {note: note};
      if (d.action === 'approve') {
        const ttl = parseInt(((document.getElementById('requestDecideTTL') || {}).value) || '0', 10);
        if (ttl > 0) body.ttl_minutes = ttl;
      }

      if (errEl) errEl.style.display = 'none';
      if (btn) btn.disabled = true;
      api(_reqURL(d.id, d.action), body).then(ok).then(resp => {
        if (btn) btn.disabled = false;
        closeRequestDecideModal();
        // The server's note is the honest description of when the approval lands —
        // a grant is authority, and authority takes effect at the next lease.
        toast((resp && resp.note) || (d.action === 'approve' ? 'Approved' : 'Denied'), 'ok');
        loadGrantRequests();
        if (d.action === 'approve') { loadGrants(); loadSecrets(); }
      }).catch(err => {
        if (btn) btn.disabled = false;
        const msg = (err && err.message) || String(err);
        _secFormError(errEl, /409|conflict|not pending/i.test(msg)
          ? msg + '\n\nSomebody else decided this first. Close and refresh.'
          : msg);
        loadGrantRequests();
      });
    }


    // ── API tokens (Task 20175) ─────────────────────────────────────────────────
    //
    // Scoped credentials for callers with no browser. The panel's job is narrow:
    // show what exists, mint one under the copy-once contract, and revoke.
    //
    // The value is handled in exactly one place — the result step of the modal —
    // and is dropped from both the DOM and this closure when the modal closes.
    // Nothing here writes it to localStorage, to a data-* attribute, or to a URL,
    // because all three survive the modal and two of them survive the tab.

    const tokState = {
      tokens: [],
      grantableRoles: [],
      projects: [],
      staticActive: false,

      // plaintext holds the freshly minted value for as long as the result step
      // is open, so the Copy button has something to copy. Cleared by
      // closeTokenModal.
      plaintext: '',
    };

    function loadTokens() {
      return api('/api/tokens').then(d => {
        d = d || {};
        tokState.tokens         = Array.isArray(d.tokens) ? d.tokens : [];
        tokState.grantableRoles = Array.isArray(d.grantable_roles) ? d.grantable_roles : [];
        tokState.projects       = Array.isArray(d.projects) ? d.projects : [];
        tokState.staticActive   = !!d.static_token_active;
        _tokRenderBanner();
        _tokRender();
        return d;
      }).catch(err => _secFail('secTokensEmpty', 'secTokensTable', err, 'API tokens'));
    }

    // _tokRenderBanner surfaces the static-token deprecation where an operator
    // will act on it: next to the feature that replaces it, not only in a startup
    // log line they scrolled past weeks ago.
    function _tokRenderBanner() {
      const el = document.getElementById('secTokensBanner');
      if (!el) return;
      const suspended = tokState.tokens.filter(t => t.status === 'suspended').length;
      const parts = [];
      if (tokState.staticActive) {
        parts.push('<strong>This hub still accepts the static <code>--token</code>.</strong><br>' +
          'It bypasses RBAC, sees every project, and cannot be revoked for one caller without ' +
          'breaking the rest. Mint scoped tokens for each caller, then retire it (Settings &rarr; ' +
          'Static admin token) and drop <code>--token</code> / <code>CLOOP_UI_TOKEN</code>.');
      }
      // Task 20422: minted while nobody's roles were checked, so its roles are
      // whatever its minter asked for. Refused until somebody who holds them
      // vouches for it under the policy now in force.
      if (suspended) {
        parts.push('<strong>' + suspended + ' token' + (suspended === 1 ? ' is' : 's are') + ' suspended.</strong><br>' +
          (suspended === 1 ? 'It was' : 'They were') + ' minted while no role policy was in force, when anybody ' +
          'signed in could mint any role. Approve each one you recognise &mdash; you must hold its roles &mdash; ' +
          'and revoke the rest.');
      }
      if (!parts.length) { el.style.display = 'none'; return; }
      el.style.display = '';
      el.innerHTML = '<span aria-hidden="true">&#9888;</span><span>' + parts.join('<br><br>') + '</span>';
    }

    function _tokRender() {
      const body  = document.getElementById('secTokensBody');
      const table = document.getElementById('secTokensTable');
      const empty = document.getElementById('secTokensEmpty');
      const count = document.getElementById('secTokensCount');
      if (!body) return;

      const rows = tokState.tokens;
      const live = rows.filter(t => t.status === 'active').length;
      if (count) count.textContent = rows.length ? '(' + live + ' active / ' + rows.length + ')' : '';
      if (!rows.length) {
        if (table) table.style.display = 'none';
        if (empty) empty.style.display = '';
        body.innerHTML = '';
        _secApplyGating();
        return;
      }
      if (empty) empty.style.display = 'none';
      if (table) table.style.display = '';

      body.innerHTML = rows.map(t => {
        const revocable = t.status !== 'revoked';
        return '<tr' + (t.status === 'active' ? '' : ' style="opacity:.6"') + '>' +
          '<td><strong>' + esc(t.name || '(unnamed)') + '</strong>' +
            (t.created_by ? '<br><span class="sec-count">by ' + esc(t.created_by) + '</span>' : '') + '</td>' +
          '<td class="sec-fp sec-hide-sm" title="The public half of the token. The secret is not stored and cannot be shown again.">' +
            esc(t.prefix || '—') + '</td>' +
          // A confined token's roles overstate it: a glasses link lists `operator`
          // but is pinned by path to the glasses views. Say so on the row, or the
          // honest reading is "a URL in someone's phone can start runs".
          '<td>' + (t.roles || []).map(r => '<span class="sec-chip kind">' + esc(r) + '</span>').join(' ') +
            (t.confinement ? ' <span class="sec-count" title="' + esc(t.confinement) + '">confined</span>' : '') + '</td>' +
          '<td>' + _tokScopeCell(t.project_scope) + '</td>' +
          '<td>' + _tokStatusCell(t) + '</td>' +
          '<td class="audit-time">' + esc(t.expires_at ? _secFmtTime(t.expires_at) : 'never') + '</td>' +
          '<td class="audit-time sec-hide-sm">' + esc(t.last_used_at ? _secFmtTime(t.last_used_at) : 'never') + '</td>' +
          '<td><div class="sec-actions">' +
            '<button class="btn" data-global-perm="audit.read" data-perm-hide data-tok-audit="' + esc(t.prefix || '') + '">Audit</button>' +
            (t.status === 'suspended'
              ? '<button class="btn primary" data-global-perm="token.admin" data-tok-approve="' + esc(t.id) + '">Approve</button>'
              : '') +
            (revocable
              ? '<button class="btn" data-global-perm="token.admin" data-tok-revoke="' + esc(t.id) + '">Revoke</button>'
              : '') +
          '</div></td>' +
        '</tr>';
      }).join('');

      body.querySelectorAll('[data-tok-revoke]').forEach(btn => {
        btn.addEventListener('click', () => revokeToken(btn.getAttribute('data-tok-revoke')));
      });
      body.querySelectorAll('[data-tok-approve]').forEach(btn => {
        btn.addEventListener('click', () => approveToken(btn.getAttribute('data-tok-approve')));
      });
      body.querySelectorAll('[data-tok-audit]').forEach(btn => {
        btn.addEventListener('click', () => secretsAuditFor('secret', btn.getAttribute('data-tok-audit')));
      });
      _secApplyGating();
    }

    function _tokScopeCell(scope) {
      if (!scope || !scope.length) {
        return '<span class="sec-count" title="Every project this token’s roles allow">all projects</span>';
      }
      return scope.map(p => '<span class="sec-chip">' + esc(p) + '</span>').join(' ');
    }

    // A token awaiting approval (Task 20422) is "suspended" where a role policy
    // is in force, and flagged where none is yet: enforcing one will suspend it.
    function _tokStatusCell(t) {
      const status = t.status;
      const cls = status === 'active' ? 'sec-ttl' : 'sec-ttl gone';
      const why = 'Minted while no role policy was in force, so its roles were never checked against one';
      let html = '<span class="' + cls + '"' + (status === 'suspended' ? ' title="' + esc(why) +
        '; refused until an admin approves it"' : '') + '>' + esc(status || 'unknown') + '</span>';
      if (status === 'active' && t.awaits_approval) {
        html += '<br><span class="sec-count" title="' + esc(why) + '. Enforcing a role policy suspends it until an ' +
          'admin approves it.">unapproved</span>';
      }
      if (t.approved_by) {
        html += '<br><span class="sec-count">approved by ' + esc(t.approved_by) + '</span>';
      }
      return html;
    }

    // ── mutations ──

    function revokeToken(id) {
      const t = tokState.tokens.filter(x => x.id === id)[0];
      const name = (t && t.name) || id;
      if (!confirm('Revoke token "' + name + '"?\n\nAny CI job, script, or device still using it starts failing on its next request. This cannot be undone — issue a new token instead.')) return;
      apiMethod('DELETE', '/api/tokens/' + encodeURIComponent(id)).then(ok).then(() => {
        toast('Token revoked', 'ok');
        loadTokens();
      }).catch(err => toast('Revoke failed: ' + ((err && err.message) || String(err)), 'err'));
    }

    // approveToken lets a token minted with no role policy in force act again
    // under the one now enforced (Task 20422). The hub refuses unless the
    // approver holds every role it carries.
    function approveToken(id) {
      const t = tokState.tokens.filter(x => x.id === id)[0];
      if (!t || !confirm('Approve token "' + (t.name || id) + '" with ' + (t.roles || []).join(', ') + '?\n\n' +
        'It was minted' + (t.created_by ? ' by ' + t.created_by : '') + ' while no role policy was in force, when ' +
        'anybody signed in could mint any role. Approve it only if you know whose it is and that it should hold ' +
        'these roles; otherwise revoke it.')) return;
      api('/api/tokens/' + encodeURIComponent(id) + '/approve', {}).then(ok).then(() => {
        toast('Token approved', 'ok');
        loadTokens();
      }).catch(err => toast('Approve failed: ' + ((err && err.message) || String(err)), 'err'));
    }

    // reviewToken is where the approvals inbox sends an administrator for one
    // token (Task 20427): the list read afresh, the row brought into view, and
    // the same confirmation and approval as its button.
    function reviewToken(id) {
      return loadTokens().then(() => {
        const row = document.getElementById('secTokensTable');
        if (row && row.scrollIntoView) row.scrollIntoView({block: 'center'});
        if (!tokState.tokens.some(t => t.id === id && t.awaits_approval)) {
          toast('That token no longer waits for approval', 'err');
          return;
        }
        approveToken(id);
      });
    }

    // ── mint modal ──

    function openTokenModal() {
      const roles = document.getElementById('tokenRoles');
      if (roles) {
        const available = tokState.grantableRoles.length ? tokState.grantableRoles : ['viewer'];
        roles.innerHTML = available.map(r =>
          '<option value="' + esc(r) + '"' + (r === 'viewer' ? ' selected' : '') + '>' + esc(r) + '</option>'
        ).join('');
      }
      const projects = document.getElementById('tokenProjects');
      if (projects) {
        projects.innerHTML = tokState.projects.length
          ? tokState.projects.map(p => '<option value="' + esc(p) + '">' + esc(p) + '</option>').join('')
          : '<option disabled>(no named projects registered)</option>';
      }
      const name = document.getElementById('tokenName');
      if (name) name.value = '';
      const err = document.getElementById('tokenError');
      if (err) err.style.display = 'none';

      _tokShowStep('form');
      openOverlay('token-overlay', {dismiss: closeTokenModal, focus: name});
      _secApplyGating();
    }

    function closeTokenModal() {
      // Drop the value from the DOM and from this closure together. Leaving it in
      // a hidden input is the browser-side equivalent of leaving a credential in a
      // buffer, and unlike the secret modal there is no way to re-fetch it, so
      // there is nothing to gain by keeping it around.
      tokState.plaintext = '';
      const pt = document.getElementById('tokenPlaintext');
      if (pt) pt.value = '';
      closeOverlay('token-overlay');
      _tokShowStep('form');
    }

    function _tokShowStep(which) {
      const form = document.getElementById('tokenFormStep');
      const res  = document.getElementById('tokenResultStep');
      if (form) form.style.display = (which === 'form') ? '' : 'none';
      if (res)  res.style.display  = (which === 'result') ? '' : 'none';
    }

    function submitToken() {
      const errEl = document.getElementById('tokenError');
      const btn   = document.getElementById('tokenSubmitBtn');
      const body = {
        name:            ((document.getElementById('tokenName') || {}).value || '').trim(),
        roles:           _tokSelected('tokenRoles'),
        project_scope:   _tokSelected('tokenProjects'),
        expires_in_days: parseInt(((document.getElementById('tokenExpiry') || {}).value) || '90', 10),
      };
      if (!body.name)         { _secFormError(errEl, 'A name is required — it is how you decide later whether to revoke it.'); return; }
      if (!body.roles.length) { _secFormError(errEl, 'Pick at least one role. A token with no role can authenticate and do nothing.'); return; }
      if (isNaN(body.expires_in_days)) body.expires_in_days = 90;

      if (errEl) errEl.style.display = 'none';
      if (btn) btn.disabled = true;

      api('/api/tokens', body).then(ok).then(d => {
        if (btn) btn.disabled = false;
        d = d || {};
        tokState.plaintext = d.plaintext || '';
        const pt = document.getElementById('tokenPlaintext');
        if (pt) pt.value = tokState.plaintext;
        const meta = document.getElementById('tokenResultMeta');
        if (meta) {
          const t = d.token || {};
          meta.innerHTML =
            '<strong>' + esc(t.name || '') + '</strong> &middot; ' +
            esc((t.roles || []).join(', ')) + ' &middot; ' +
            (t.project_scope && t.project_scope.length ? esc(t.project_scope.join(', ')) : 'all projects') +
            ' &middot; expires ' + esc(t.expires_at ? _secFmtTime(t.expires_at) : 'never');
        }
        _tokShowStep('result');
        setTimeout(() => { if (pt) { pt.focus(); pt.select(); } }, 50);
        loadTokens();
      }).catch(err => {
        if (btn) btn.disabled = false;
        _secFormError(errEl, (err && err.message) || String(err));
      });
    }

    function copyTokenPlaintext() {
      const value = tokState.plaintext;
      if (!value) return;
      const done = () => {
        const btn = document.getElementById('tokenCopyBtn');
        if (btn) {
          btn.textContent = 'Copied';
          setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
        }
        toast('Token copied to clipboard', 'ok');
      };
      // navigator.clipboard needs a secure context, which a hub behind plaintext
      // HTTP on a LAN will not have. Fall back to selecting the field so the value
      // is still one keystroke away instead of unreachable.
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(value).then(done).catch(() => _tokSelectField());
        return;
      }
      _tokSelectField();
    }

    function _tokSelectField() {
      const pt = document.getElementById('tokenPlaintext');
      if (!pt) return;
      pt.focus();
      pt.select();
      toast('Press Ctrl/Cmd+C to copy', 'ok');
    }

    function _tokSelected(id) {
      const el = document.getElementById(id);
      if (!el || !el.options) return [];
      return Array.prototype.slice.call(el.options)
        .filter(o => o.selected && !o.disabled)
        .map(o => o.value);
    }

    const sessState = {
      rows: [],
      total: 0,
      truncated: false,
      absoluteTTL: 0,
      idleTimeout: 0,
      cliAbsoluteTTL: 0,
      cliIdleTimeout: 0,
      durable: true,
      idpRevocation: true,
      maxClaimAge: 0,
      claimsRefused: 0,
    };

    function loadSessions() {
      return api('/api/sessions').then(d => {
        d = d || {};
        sessState.rows          = Array.isArray(d.sessions) ? d.sessions : [];
        sessState.total         = typeof d.total === 'number' ? d.total : sessState.rows.length;
        sessState.truncated     = !!d.truncated;
        sessState.absoluteTTL   = d.absolute_ttl_seconds || 0;
        sessState.idleTimeout   = d.idle_timeout_seconds || 0;
        sessState.cliAbsoluteTTL = d.cli_absolute_ttl_seconds || 0;
        sessState.cliIdleTimeout = d.cli_idle_timeout_seconds || 0;
        sessState.durable       = d.durable !== false;
        sessState.idpRevocation = d.idp_revocation !== false;
        sessState.maxClaimAge   = d.max_claim_age_seconds || 0;
        sessState.claimsRefused = d.claims_refused || 0;
        _sessRenderPolicy();
        _sessRenderBanner();
        _sessRender();
        return d;
      }).catch(err => _secFail('secSessionsEmpty', 'secSessionsTable', err, 'sessions'));
    }

    // _sessRenderPolicy states the two clocks in the panel. An operator looking at
    // "idle 3h" needs to know what it is measured against without going to find
    // the YAML.
    function _sessRenderPolicy() {
      const el = document.getElementById('secSessionsPolicy');
      if (!el) return;
      const idle = sessState.idleTimeout > 0
        ? 'go unused for ' + _secFmtDuration(sessState.idleTimeout)
        : 'never time out on inactivity';
      // The claim-freshness sentence is a separate statement because it bounds a
      // different thing (Task 20273): the two clauses above say when a session
      // ends, this one says how current the *authority* inside a live session must
      // be before it is used for something consequential.
      const claims = sessState.maxClaimAge > 0
        ? ' Group and role claims older than ' + esc(_secFmtDuration(sessState.maxClaimAge)) +
          ' are re-checked with the identity provider before any action above operator ' +
          '(granting credentials, minting tokens, managing users or executors), and the action is refused ' +
          'if it cannot be confirmed.'
        : ' Claim-freshness checking is disabled (<code>max_claim_age_minutes: -1</code>), so privileged ' +
          'actions use the groups and roles captured at sign-in however old they are.';
      // A terminal's session (cloop login) runs on clocks of its own, never
      // longer than a browser's; said only when they differ.
      const cli = sessState.cliAbsoluteTTL > 0 &&
        (sessState.cliAbsoluteTTL !== sessState.absoluteTTL || sessState.cliIdleTimeout !== sessState.idleTimeout)
        ? ' Terminal sessions (<code>cloop login</code>) end after ' + esc(_secFmtDuration(sessState.cliAbsoluteTTL)) +
          (sessState.cliIdleTimeout > 0 ? ', or after ' + esc(_secFmtDuration(sessState.cliIdleTimeout)) + ' unused.' : '.')
        : '';
      const refused = sessState.claimsRefused > 0
        ? ' <strong>' + sessState.claimsRefused + '</strong> privileged action' +
          (sessState.claimsRefused === 1 ? ' has' : 's have') +
          ' been refused since startup because claims could not be confirmed.'
        : '';
      el.innerHTML =
        'Sessions end after ' + esc(_secFmtDuration(sessState.absoluteTTL)) + ' regardless of activity, or sooner if they ' +
        esc(idle) + '. Terminating one takes effect on this hub immediately and on any other replica within 30 seconds; ' +
        'work already running on behalf of that user is not interrupted, only their access to start more.' +
        cli + claims + refused;
    }

    // _sessRenderBanner surfaces the two degraded modes where the operator will act
    // on them. Both are legitimate configurations, and neither is discoverable from
    // the table itself — a session list looks identical whether or not a restart
    // will empty it.
    function _sessRenderBanner() {
      const el = document.getElementById('secSessionsBanner');
      if (!el) return;
      const warn = [];
      if (!sessState.durable) {
        warn.push('<strong>Sessions are process-local.</strong> They are not written to the control-plane ' +
          'database, so a restart or a rolling upgrade signs every user out.');
      }
      if (!sessState.idpRevocation) {
        warn.push('<strong>IdP revocation is not armed.</strong> No refresh token is retained, so disabling a ' +
          'user at the identity provider does not end their cloop session &mdash; only the timeouts above, or a ' +
          'termination here, will. Set <code>CLOOP_SECRET_KEY</code> to enable it.');
      }
      if (!warn.length) { el.style.display = 'none'; el.innerHTML = ''; return; }
      el.style.display = '';
      el.innerHTML = '<span aria-hidden="true">&#9888;</span><span>' + warn.join('<br><br>') + '</span>';
    }

    function _sessRender() {
      const body  = document.getElementById('secSessionsBody');
      const table = document.getElementById('secSessionsTable');
      const empty = document.getElementById('secSessionsEmpty');
      const count = document.getElementById('secSessionsCount');
      if (!body) return;

      const rows = sessState.rows;
      if (count) {
        // Say so when the response was capped: a count that silently equals the
        // cap reads as "that is all of them".
        count.textContent = !rows.length ? ''
          : sessState.truncated ? '(showing ' + rows.length + ' of ' + sessState.total + ')'
          : '(' + rows.length + ')';
      }
      if (!rows.length) {
        if (table) table.style.display = 'none';
        if (empty) empty.style.display = '';
        body.innerHTML = '';
        _secApplyGating();
        return;
      }
      if (empty) empty.style.display = 'none';
      if (table) table.style.display = '';

      body.innerHTML = rows.map(s => {
        const who = s.display_name || s.email || s.subject || '(unknown)';
        return '<tr' + (s.current ? ' style="background:var(--hover-bg)"' : '') + '>' +
          '<td><strong>' + esc(who) + '</strong>' +
            (s.email && s.email !== who ? '<br><span class="sec-count">' + esc(s.email) + '</span>' : '') +
            (s.current ? ' <span class="sec-chip kind">this session</span>' : '') +
            (s.kind === 'cli' ? ' <span class="sec-chip kind" title="signed in with cloop login">terminal</span>' : '') + '</td>' +
          '<td class="sec-fp">' + esc(s.ip || '—') + '</td>' +
          '<td class="sec-hide-sm" title="' + esc(s.user_agent || '') + '">' + esc(_sessDevice(s.user_agent, s)) + '</td>' +
          '<td class="audit-time sec-hide-sm">' + esc(_secFmtTime(s.issued_at)) + '</td>' +
          '<td>' + _sessIdleCell(s) + '</td>' +
          '<td><span class="' + _secTTLClass(s.expires_in_seconds) + '">' +
            esc(_secFmtDuration(Math.max(0, s.expires_in_seconds || 0))) + '</span></td>' +
          '<td class="audit-time sec-hide-sm">' +
            esc(s.idp_checked_at ? _secFmtTime(s.idp_checked_at) : 'never') + '</td>' +
          '<td>' + _sessClaimCell(s) + '</td>' +
          '<td><div class="sec-actions">' +
            '<button class="btn" data-global-perm="session.admin" data-sess-revoke="' + esc(s.id) + '">' +
              (s.current ? 'End mine' : 'Terminate') + '</button>' +
          '</div></td>' +
        '</tr>';
      }).join('');

      body.querySelectorAll('[data-sess-revoke]').forEach(btn => {
        btn.addEventListener('click', () => revokeSession(btn.getAttribute('data-sess-revoke')));
      });
      _secApplyGating();
    }

    // _sessClaimCell renders how long ago the IdP last asserted this session's
    // groups and roles, flagged when that is past the configured bound (Task 20273).
    //
    // Worth its own column next to "IdP checked" precisely because operators read
    // that one as claim freshness and on most providers it is not: a refresh grant
    // that returns no id_token renews the session without restating who the user
    // is. A row showing "IdP checked: 30s ago / Claim age: 6h" is a session whose
    // authority nobody has re-confirmed since this morning, and there is no other
    // place in the dashboard that fact appears.
    //
    // The stale flag is the server's verdict, not a client-side comparison against
    // max_claim_age: the provider's own access-token expiry can make claims stale
    // earlier than the configured bound, and re-deriving that here would let the
    // panel disagree with the gate that actually refuses the action.
    function _sessClaimCell(s) {
      if (!s.claims_as_of) return '<span class="sec-count">unknown</span>';
      const age = _secFmtDuration(Math.max(0, s.claim_age_seconds || 0));
      if (!s.claims_stale) return esc(age);
      return '<span class="sec-chip warn" title="' +
        esc('The identity provider has not confirmed these claims recently enough for a privileged action. ' +
            'The next one will re-check synchronously.') +
        '">' + esc(age) + ' &middot; stale</span>';
    }

    // _sessIdleCell colours the idle column against the configured timeout, so a
    // session about to lapse on its own is visually distinct from one that is
    // simply quiet. Without the comparison "idle 2h" means nothing on its own.
    function _sessIdleCell(s) {
      const idle = Math.max(0, s.idle_seconds || 0);
      // A terminal's session idles out on its own clock.
      const limit = s.kind === 'cli' ? sessState.cliIdleTimeout : sessState.idleTimeout;
      let cls = 'sec-ttl';
      if (limit > 0) {
        const left = limit - idle;
        if (left <= 0)               cls = 'sec-ttl gone';
        else if (left < limit * 0.2) cls = 'sec-ttl warn';
      }
      return '<span class="' + cls + '">' + esc(_secFmtDuration(idle)) + '</span>';
    }

    // _sessDevice reduces a User-Agent to something a human can scan. Best effort
    // and purely cosmetic: the full string is in the cell's title, and nothing
    // keys off either — a User-Agent is attacker-supplied, so it is a label to
    // recognise a session by, never an input to a decision.
    function _sessDevice(ua, s) {
      // A terminal signed in with `cloop login` (Task 20412) names its host;
      // its user agent is cloop's own.
      if (s && s.kind === 'cli') return 'Terminal' + (s.client ? ' · ' + s.client : '');
      if (!ua) return '—';
      const browser =
        /Edg\//.test(ua)                        ? 'Edge'    :
        /OPR\/|Opera/.test(ua)                  ? 'Opera'   :
        /Chrome\//.test(ua)                     ? 'Chrome'  :
        /Firefox\//.test(ua)                    ? 'Firefox' :
        /Safari\//.test(ua)                     ? 'Safari'  :
        /curl\//.test(ua)                       ? 'curl'    : '';
      const os =
        /Windows/.test(ua)                      ? 'Windows' :
        /Android/.test(ua)                      ? 'Android' :
        /iPhone|iPad|iOS/.test(ua)              ? 'iOS'     :
        /Mac OS X|Macintosh/.test(ua)           ? 'macOS'   :
        /Linux/.test(ua)                        ? 'Linux'   : '';
      const label = [browser, os].filter(Boolean).join(' on ');
      return label || ua.slice(0, 40);
    }

    // ── mutations ──

    function revokeSession(id) {
      const s = sessState.rows.filter(x => x.id === id)[0];
      const who = (s && (s.display_name || s.email || s.subject)) || 'this user';
      const mine = s && s.current;
      const msg = mine
        ? 'End your own session?\n\nYou will be signed out of this tab immediately.'
        : 'Terminate the session for ' + who + '?\n\nTheir next request is refused and they must sign in again. ' +
          'This does not disable the account — they can sign straight back in unless you also disable them at the identity provider.';
      if (!confirm(msg)) return;
      apiMethod('DELETE', '/api/sessions/' + encodeURIComponent(id)).then(ok).then(() => {
        if (mine) { window.location.href = '/auth/login'; return; }
        toast('Session terminated', 'ok');
        loadSessions();
      }).catch(err => toast('Terminate failed: ' + ((err && err.message) || String(err)), 'err'));
    }


    // ── Offboarding: sever every credential one identity holds (Task 20261) ─────
    //
    // The form is its own deferred script, fetched the first time someone presses
    // Preview (Task 20379): it is admin-only, and even this panel's script has no
    // room for code most of its visitors never run. This is the button's wiring
    // and the hand-over of the helpers it calls.
    function offboardPreview() {
      return h.panel('offboard', {
        apiMethod, esc, toast, gate: () => _secApplyGating(), sessions: () => loadSessions(),
      }).then(p => p.preview()).catch(() => toast('Could not load the offboarding panel', 'err'));
    }

    // ── the OpenRouter key card (Task 20551) ──
    //
    // The key a person's OpenRouter runs spend, added, replaced and deleted
    // here. On a hub with sign-on it is theirs alone; without one, nobody
    // owns a secret and it is the hub's, shared. The key goes one way: sealed
    // on arrival and never shown again, by this card or by any answer from
    // the hub, so the field is a password field emptied after each try.
    // Every write asks for a recent sign-in, and a refusal names what is wrong
    // with the paste without quoting it. Replacing keeps the secret, its
    // grants and the projects that spend it; the next dispatch spends the
    // new key.
    let orReplacing = '';

    function _orKeys() {
      const solo = !h.oidc();
      return secState.secrets.filter(x => x.kind === 'openrouter_api_key' && (solo ? !x.personal : x.mine));
    }

    function _secRenderORKey() {
      const list = document.getElementById('secORList');
      if (!list) return;
      const title = document.getElementById('secORTitle');
      if (title) title.textContent = h.oidc() ? 'Your OpenRouter key' : 'The hub\u2019s OpenRouter key';
      // Only sign-in can be asked for again.
      const sudo = document.getElementById('secORSudo');
      if (sudo) sudo.style.display = h.oidc() ? '' : 'none';
      const keys = _orKeys().sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
      list.innerHTML = keys.length ? keys.map((x, i) => {
        const g = x.active_grants || 0;
        return '<div class="sec-or-row" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;' +
          'justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border)">' +
          '<span style="min-width:0;overflow-wrap:anywhere"><strong>' + esc(x.name) + '</strong>' +
          (keys.length > 1 && i === 0 ? ' <span class="sec-chip">read for credit</span>' : '') +
          '<span class="sec-hint" style="display:block;margin:2px 0 0">Added ' + esc(_secFmtTime(x.created_at)) +
          ' \u00b7 ' + (g ? 'granted to ' + g + ' project' + (g === 1 ? '' : 's') : 'not granted to a project yet') +
          '</span></span><span style="display:flex;gap:6px">' +
          '<button class="btn" type="button" data-act="replaceORKey" data-arg="' + esc(x.id) + '">Replace</button>' +
          '<button class="btn danger" type="button" data-act="deleteSecret" data-arg="' + esc(x.id) + '">Delete</button>' +
          '</span></div>';
      }).join('') : '<div class="sec-hint">No OpenRouter key yet. Add one to run projects on OpenRouter; ' +
        'grant it to a project from that project\u2019s Overview.</div>';
    }

    function _orForm(show, label) {
      const form = document.getElementById('secORForm');
      const input = document.getElementById('secORKey');
      const add = document.getElementById('secORAdd');
      const err = document.getElementById('secORErr');
      if (input) input.value = '';
      if (err) err.textContent = '';
      if (form) form.style.display = show ? '' : 'none';
      if (add) add.style.display = show ? 'none' : '';
      const l = document.getElementById('secORLabel');
      if (l && label) l.textContent = label;
      if (show && input) input.focus();
    }

    function addORKey() {
      orReplacing = '';
      _orForm(true, 'OpenRouter API key');
    }

    function replaceORKey(id) {
      const sec = secState.secrets.filter(x => x.id === id)[0];
      orReplacing = id;
      _orForm(true, 'New key for ' + ((sec && sec.name) || id));
    }

    function cancelORKey() {
      orReplacing = '';
      _orForm(false);
    }

    function saveORKey() {
      const input = document.getElementById('secORKey');
      const err = document.getElementById('secORErr');
      const key = ((input && input.value) || '').trim();
      const say = m => { if (err) err.textContent = m; };
      if (!key) { say('Paste the key first.'); return; }
      if (!/^sk-or-/.test(key)) { say('An OpenRouter key starts sk-or- (sk-or-v1-\u2026); create one at openrouter.ai/settings/keys.'); return; }
      const replacing = orReplacing;
      const req = replacing
        ? api('/api/secrets/' + encodeURIComponent(replacing) + '/renew', {token: key})
        : api('/api/secrets', {
          name: 'openrouter-key-' + Array.from(crypto.getRandomValues(new Uint8Array(3)), b => b.toString(16).padStart(2, '0')).join(''),
          kind: 'openrouter_api_key', payload: key, personal: h.oidc(),
        });
      if (input) input.value = '';
      req.then(ok).then(() => {
        orReplacing = '';
        _orForm(false);
        toast(replacing ? 'OpenRouter key replaced' : 'OpenRouter key saved', 'ok');
        loadSecrets(); loadGrants();
      }).catch(e => say((e && e.message) || String(e)));
    }

    const open = loadSecretsPanel;

    return h.mount({
      open, loadSecretsPanel, loadSecrets, loadGrants, loadLeases, secretsAuditFor, deleteSecret,
      revokeGrant, revokeLease, openSecretModal, closeSecretModal, onSecretKindChange,
      submitSecret, openGrantModal, closeGrantModal, onGrantKindChange, submitGrant, previewGrantSubject,
      loadGrantRequests, toggleRequestUses, openRequestModal, closeRequestModal,
      onRequestSecretChange, submitRequest, withdrawRequest, approveRequest, denyRequest, reviewRequest, reviewToken,
      closeRequestDecideModal, submitDecision, loadTokens, revokeToken, openTokenModal,
      closeTokenModal, submitToken, copyTokenPlaintext, loadSessions, revokeSession,
      offboardPreview, openShareModal, closeShareModal, submitShare, stopSharing, giveBackShare,
      addORKey, replaceORKey, cancelORKey, saveORKey
    }, 'secrets', `
      <div class="section">
        <div class="section-title" style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
          Secrets &amp; grants
          <span style="font-size:11px;font-weight:400;color:var(--muted)">global &mdash; maintainer and above</span>
          <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:auto" data-act="loadSecretsPanel" title="Reload secrets, grants and leases">&#8635; Refresh</button>
          <button class="btn" data-global-perm="secret.grant" style="padding:4px 10px;font-size:12px" data-act="openSecretModal" title="Store a new sealed credential">+ Secret</button>
          <button class="btn primary" data-global-perm="secret.grant" style="padding:4px 10px;font-size:12px" data-act="openGrantModal" title="Authorise a subject to use a resource, with a TTL">+ Grant</button>
        </div>
        <p style="font-size:12px;color:var(--muted);margin-top:4px;margin-bottom:12px">
          A <strong>secret</strong> is a sealed credential at rest. A <strong>grant</strong> says which executor or
          project may use one, under which allowlist, until when. A <strong>lease</strong> is what an executor is
          actually holding right now &mdash; minutes, not days &mdash; and is the only thing here that puts a
          credential on a disk. cloop never returns secret material through this panel: rows carry a fingerprint
          of the sealed record, never the value.
        </p>

        <div id="secBrokerBanner" class="sec-banner" style="display:none"></div>

        <div class="sec-sub" id="secORSection" data-global-perm="secret.own" data-perm-hide>
          <div class="sec-subtitle" id="secORTitle">Your OpenRouter key</div>
          <p class="sec-hint">
            The key your OpenRouter runs spend. It is sealed when you save it and never shown again, here or in
            any answer from the hub. A run in a sandbox never receives it: the hub&rsquo;s model relay spends it
            there.<span id="secORSudo"> Saving, replacing or deleting it asks you to confirm it is you.</span>
          </p>
          <div id="secORList"></div>
          <div id="secORForm" style="display:none;margin-top:8px">
            <label class="form-label" for="secORKey" id="secORLabel">OpenRouter API key</label>
            <div style="display:flex;gap:8px;flex-wrap:wrap">
              <input class="form-input" id="secORKey" type="password" autocomplete="off" spellcheck="false"
                     maxlength="256" placeholder="sk-or-v1-&hellip;" style="flex:1 1 220px;min-width:0" data-enter="saveORKey">
              <button class="btn primary" type="button" data-act="saveORKey">Save</button>
              <button class="btn" type="button" data-act="cancelORKey">Cancel</button>
            </div>
            <div id="secORErr" class="form-hint" role="alert" style="color:var(--red);margin-top:4px;overflow-wrap:anywhere"></div>
          </div>
          <button class="btn" type="button" id="secORAdd" data-act="addORKey" style="margin-top:8px">Add an OpenRouter key</button>
        </div>

        <div class="sec-sub" data-global-perm="secret.request" data-perm-hide>
          <div class="sec-subtitle">
            Access requests <span class="sec-count" id="secRequestsCount"></span>
            <span style="font-size:11px;font-weight:400;color:var(--muted)">operator may ask &mdash; <code>secret.request</code>; maintainer decides &mdash; <code>secret.grant</code></span>
            <label class="filter-check" style="font-weight:400;font-size:11.5px;margin-left:auto">
              <select class="filter-select" id="secRequestsFilter" data-change="loadGrantRequests"
                      aria-label="Filter access requests by state" title="Filter by state">
                <option value="">all states</option>
                <option value="pending">pending</option>
                <option value="approved">approved</option>
                <option value="denied">denied</option>
                <option value="withdrawn">withdrawn</option>
                <option value="expired">expired</option>
              </select>
            </label>
            <button class="btn" data-global-perm="secret.request"
                    style="padding:3px 9px;font-size:12px"
                    data-act="openRequestModal" title="Ask for a credential you do not have">+ Request access</button>
          </div>
          <p class="sec-hint">
            The other direction through the broker. Asking confers nothing &mdash; a request is a row with a
            justification on it &mdash; while approving mints a real credential, which is why the two take
            different permissions. Nobody can approve their own request, whatever they hold.
          </p>
          <div id="secRequestsEmpty" class="audit-empty" style="display:none">
            No access requests.
          </div>
          <div class="table-scroll" style="overflow-x:auto">
            <table class="audit-table" id="secRequestsTable" style="display:none">
              <thead>
                <tr>
                  <th>Requested by</th>
                  <th>Secret</th>
                  <th>Subject</th>
                  <th class="sec-hide-sm">Constraints</th>
                  <th style="width:90px">Wants</th>
                  <th class="sec-hide-sm">Justification</th>
                  <th style="width:80px">State</th>
                  <th style="width:90px">Deadline</th>
                  <th></th>
                </tr>
              </thead>
              <tbody id="secRequestsBody"></tbody>
            </table>
          </div>
        </div>

        <div class="sec-sub">
          <div class="sec-subtitle">Stored secrets <span class="sec-count" id="secSecretsCount"></span></div>
          <div id="secSecretsEmpty" class="audit-empty" style="display:none">
            No secrets stored. Add one, then grant it to a project or executor.
          </div>
          <div class="table-scroll" style="overflow-x:auto">
            <table class="audit-table" id="secSecretsTable" style="display:none">
              <thead>
                <tr>
                  <th>Name</th>
                  <th style="width:130px">Kind</th>
                  <th style="width:200px" class="sec-hide-sm">Fingerprint</th>
                  <th style="width:90px">Grants</th>
                  <th style="width:170px" class="sec-hide-sm">Created</th>
                  <th style="width:170px"></th>
                </tr>
              </thead>
              <tbody id="secSecretsBody"></tbody>
            </table>
          </div>
        </div>

        <div class="sec-sub">
          <div class="sec-subtitle">
            Grants <span class="sec-count" id="secGrantsCount"></span>
            <label class="filter-check" style="font-weight:400;font-size:11.5px;margin-left:auto">
              <input type="checkbox" id="secGrantsActiveOnly" data-change="loadGrants"> Active only
            </label>
          </div>
          <div id="secGrantsEmpty" class="audit-empty" style="display:none">No grants.</div>
          <div class="table-scroll" style="overflow-x:auto">
            <table class="audit-table" id="secGrantsTable" style="display:none">
              <thead>
                <tr>
                  <th style="width:130px">Kind</th>
                  <th>Resource</th>
                  <th style="width:190px">Subject</th>
                  <th class="sec-hide-sm">Constraints</th>
                  <th style="width:100px">Status</th>
                  <th style="width:110px">Expires in</th>
                  <th style="width:180px"></th>
                </tr>
              </thead>
              <tbody id="secGrantsBody"></tbody>
            </table>
          </div>
          <div id="secGrantRevokeResult" class="sec-hint" style="display:none"></div>
        </div>

        <div class="sec-sub">
          <div class="sec-subtitle">Live leases <span class="sec-count" id="secLeasesCount"></span></div>
          <p class="sec-hint">
            Credentials materialised into a running workload's memory-backed directory. Revoking wipes that
            directory now and pushes a scrub to every executor already holding the credential, rather than
            waiting for the task to exit.
          </p>
          <p class="sec-hint">
            <strong>What a scrub reaches:</strong> credential files are wiped and egress allowlist entries are
            dropped, so the next read or connection fails. An environment variable is dropped from the agent's
            memory, but a task that already has it in its own environment keeps it &mdash; no control plane can
            reach into another process. Use <em>Revoke &amp; kill</em> when the credential itself is compromised.
            A lease held by an offline agent shows <em>unreachable</em> and is replayed when it reconnects.
          </p>
          <div id="secLeasesEmpty" class="audit-empty" style="display:none">
            No leases outstanding. Nothing on this hub is holding a brokered credential.
          </div>
          <div class="table-scroll" style="overflow-x:auto">
            <table class="audit-table" id="secLeasesTable" style="display:none">
              <thead>
                <tr>
                  <th style="width:170px">Executor</th>
                  <th style="width:180px">Project</th>
                  <th>Credentials</th>
                  <th style="width:120px">Time left</th>
                  <th style="width:150px">Revocation</th>
                  <th style="width:170px" class="sec-hide-sm">Issued</th>
                  <th style="width:230px"></th>
                </tr>
              </thead>
              <tbody id="secLeasesBody"></tbody>
            </table>
          </div>
        </div>

        <div class="sec-sub" data-global-perm="token.admin" data-perm-hide>
          <div class="sec-subtitle" style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
            API tokens <span class="sec-count" id="secTokensCount"></span>
            <span style="font-size:11px;font-weight:400;color:var(--muted)">admin only &mdash; <code>token.admin</code></span>
            <button class="btn" data-global-perm="token.admin" data-perm-hide
                    style="padding:3px 9px;font-size:12px;margin-left:auto"
                    data-act="openTokenModal" title="Mint a scoped token for CI, a script, or an edge device">+ Token</button>
          </div>
          <p class="sec-hint">
            A token authenticates a caller that has no browser: CI, a deploy script, an edge device. Unlike the
            static <code>--token</code> it is <strong>not</strong> an authorization bypass &mdash; it carries roles,
            can be limited to specific projects, expires, and is revocable on its own. cloop stores a salted hash,
            so a token value is shown exactly once and can never be read back.
          </p>
          <div id="secTokensBanner" class="sec-banner" style="display:none"></div>
          <div id="secTokensEmpty" class="audit-empty" style="display:none">
            No API tokens. Mint one to give CI or an edge device a credential narrower than the whole hub.
          </div>
          <div class="table-scroll" style="overflow-x:auto">
            <table class="audit-table" id="secTokensTable" style="display:none">
              <thead>
                <tr>
                  <th>Name</th>
                  <th style="width:190px" class="sec-hide-sm">Prefix</th>
                  <th style="width:150px">Roles</th>
                  <th style="width:160px">Projects</th>
                  <th style="width:90px">Status</th>
                  <th style="width:120px">Expires</th>
                  <th style="width:120px" class="sec-hide-sm">Last used</th>
                  <th style="width:150px"></th>
                </tr>
              </thead>
              <tbody id="secTokensBody"></tbody>
            </table>
          </div>
        </div>

        <div class="sec-sub" data-global-perm="session.admin" data-perm-hide>
          <div class="sec-subtitle" style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
            Active sessions <span class="sec-count" id="secSessionsCount"></span>
            <span style="font-size:11px;font-weight:400;color:var(--muted)">admin only &mdash; <code>session.admin</code></span>
            <button class="btn" style="padding:3px 9px;font-size:12px;margin-left:auto"
                    data-act="loadSessions" title="Reload the session list">Refresh</button>
          </div>
          <p class="sec-hint" id="secSessionsPolicy"></p>
          <div id="secSessionsBanner" class="sec-banner" style="display:none"></div>
          <div id="secSessionsEmpty" class="audit-empty" style="display:none">
            Nobody is signed in right now.
          </div>
          <div class="table-scroll" style="overflow-x:auto">
            <table class="audit-table" id="secSessionsTable" style="display:none">
              <thead>
                <tr>
                  <th>User</th>
                  <th style="width:130px">IP</th>
                  <th class="sec-hide-sm">Device</th>
                  <th style="width:120px" class="sec-hide-sm">Signed in</th>
                  <th style="width:110px">Idle</th>
                  <th style="width:110px">Expires in</th>
                  <th style="width:120px" class="sec-hide-sm">IdP checked</th>
                  <th style="width:110px">Claim age</th>
                  <th style="width:130px"></th>
                </tr>
              </thead>
              <tbody id="secSessionsBody"></tbody>
            </table>
          </div>
        </div>

        <div class="sec-sub" data-global-perm="user.manage" data-perm-hide>
          <div class="sec-subtitle" style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
            Offboard a user
            <span style="font-size:11px;font-weight:400;color:var(--muted)">admin only &mdash; <code>user.manage</code></span>
          </div>
          <p class="sec-hint">
            Severs every credential surface one identity holds &mdash; sessions, API tokens,
            glasses links, secret leases and running tasks &mdash; and writes a deny binding so a
            fresh sign-in gets nothing either. What they keep here is destroyed: personal secrets
            and the grants over them, pending grant requests, and their Claude Code login on every
            hub member. Projects they own are reported, never deleted.
            Preview first: nothing is changed until you confirm.
          </p>
          <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
            <input type="text" id="offboardIdentity" data-enter="offboardPreview" placeholder="email address or IdP subject"
                   style="flex:1;min-width:220px;padding:6px 10px;border:1px solid var(--border);border-radius:6px;background:var(--surface);color:var(--text)">
            <button class="btn" id="offboardPreviewBtn" data-global-perm="user.manage" data-act="offboardPreview">Preview</button>
          </div>
          <label class="sec-hint" style="display:flex;gap:6px;align-items:center;margin-top:8px">
            <input type="checkbox" id="offboardKeep">
            Legal hold &mdash; keep their personal secrets and Claude Code logins (access is still severed)
          </label>
          <div id="offboardResult" style="display:none;margin-top:12px"></div>
        </div>
      </div>`, `
      <div id="secret-overlay" data-overlay="flex" data-dismiss="closeSecretModal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:50;align-items:center;justify-content:center">
        <div style="background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:24px;width:640px;max-width:95vw;max-height:90vh;overflow:auto">
          <h2 style="font-size:15px;font-weight:600;margin-bottom:6px">Store a secret</h2>
          <p style="font-size:12px;color:var(--muted);margin-bottom:16px;line-height:1.5">
            The payload is sealed with the hub's <code>CLOOP_SECRET_KEY</code> on arrival and is never returned by any
            endpoint &mdash; not to this panel, not to the API, not to the audit log. Storing it grants nothing on its
            own; add a grant afterwards to say who may use it.
          </p>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="secretName">Name</label>
              <input class="form-input" id="secretName" placeholder="prod-deploy-pat">
            </div>
            <div class="form-group">
              <label class="form-label" for="secretKind">Kind</label>
              <select class="form-select" id="secretKind" data-change="onSecretKindChange"></select>
            </div>
          </div>
          <div class="form-group" id="secretPayloadGroup">
            <label class="form-label" for="secretPayload">Payload</label>
            <textarea class="form-input" id="secretPayload" rows="6" spellcheck="false" autocomplete="off"
                      style="font-family:var(--mono, monospace);font-size:12px" placeholder="ghp_…"></textarea>
            <div class="sec-hint" id="secretPayloadHint" style="margin-top:6px"></div>
          </div>
          <div id="secretEgressBox" style="display:none"></div>
          <div class="form-group" id="secretOwnershipGroup">
            <label class="form-label">Who it belongs to</label>
            <label class="sec-own-opt"><input type="radio" name="secretOwnership" id="secretOwnPersonal" value="personal" checked>
              <span><strong>Mine</strong> &mdash; only you can see, use or delete it. Use this for your own GitHub token,
              kubeconfig or registry login.</span></label>
            <label class="sec-own-opt" id="secretOwnSharedRow" data-global-perm="secret.grant" data-perm-hide>
              <input type="radio" name="secretOwnership" id="secretOwnShared" value="shared">
              <span><strong>Shared</strong> &mdash; the organisation's credential. Every maintainer can see it and grant it
              to any project.</span></label>
          </div>
          <div id="secretError" style="font-size:12px;color:var(--red);margin-bottom:8px;display:none"></div>
          <div class="modal-footer">
            <button class="btn" data-act="closeSecretModal">Cancel</button>
            <button class="btn primary" id="secretSubmitBtn" data-global-perm="secret.own" data-act="submitSecret">Store secret</button>
          </div>
        </div>
      </div>
      <div id="token-overlay" data-overlay="flex" data-dismiss="closeTokenModal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:50;align-items:center;justify-content:center">
        <div style="background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:24px;width:640px;max-width:95vw;max-height:90vh;overflow:auto">

          <div id="tokenFormStep">
            <h2 style="font-size:15px;font-weight:600;margin-bottom:6px">New API token</h2>
            <p style="font-size:12px;color:var(--muted);margin-bottom:16px;line-height:1.5">
              The token acts with the roles you pick and nothing more. You can only grant roles you hold yourself &mdash;
              the list below is already filtered to those. Leave the project list empty to allow every project your roles
              permit, or pick specific ones to pin it down.
            </p>
            <div class="form-group">
              <label class="form-label" for="tokenName">Name</label>
              <input class="form-input" id="tokenName" placeholder="github-actions — payments deploy" autocomplete="off">
              <div class="sec-hint" style="margin-top:6px">Describe what uses it, so a future you can decide whether to revoke it.</div>
            </div>
            <div class="form-row">
              <div class="form-group">
                <label class="form-label" for="tokenRoles">Roles</label>
                <select class="form-select" id="tokenRoles" multiple size="4" style="height:auto"></select>
                <div class="sec-hint" style="margin-top:6px">Ctrl/Cmd-click for more than one.</div>
              </div>
              <div class="form-group">
                <label class="form-label" for="tokenExpiry">Expires in</label>
                <select class="form-select" id="tokenExpiry">
                  <option value="7">7 days</option>
                  <option value="30">30 days</option>
                  <option value="90" selected>90 days</option>
                  <option value="365">1 year</option>
                  <option value="0">Never</option>
                </select>
                <div class="sec-hint" style="margin-top:6px">A token that never expires is one nobody remembers to retire.</div>
              </div>
            </div>
            <div class="form-group">
              <label class="form-label" for="tokenProjects">Projects</label>
              <select class="form-select" id="tokenProjects" multiple size="5" style="height:auto"></select>
              <div class="sec-hint" style="margin-top:6px">
                Nothing selected means every project. A scoped token cannot read or change a project outside this list &mdash;
                it is told the project does not exist.
              </div>
            </div>
            <div id="tokenError" style="font-size:12px;color:var(--red);margin-bottom:8px;display:none"></div>
            <div class="modal-footer">
              <button class="btn" data-act="closeTokenModal">Cancel</button>
              <button class="btn primary" id="tokenSubmitBtn" data-global-perm="token.admin" data-act="submitToken">Create token</button>
            </div>
          </div>

          <div id="tokenResultStep" style="display:none">
            <h2 style="font-size:15px;font-weight:600;margin-bottom:6px">Copy your token now</h2>
            <p style="font-size:12px;color:var(--muted);margin-bottom:14px;line-height:1.5">
              This is the only time cloop will show it. Only a salted hash is stored, so the value cannot be recovered &mdash;
              if you lose it, revoke this token and mint another.
            </p>
            <div style="display:flex;gap:8px;align-items:stretch;margin-bottom:12px">
              <input class="form-input" id="tokenPlaintext" readonly spellcheck="false"
                     style="font-family:var(--mono, monospace);font-size:12px;flex:1" data-action="selectText">
              <button class="btn primary" id="tokenCopyBtn" data-act="copyTokenPlaintext" style="white-space:nowrap">Copy</button>
            </div>
            <div class="sec-hint" style="margin-bottom:14px">
              Use it as <code>Authorization: Bearer &lt;token&gt;</code>.
            </div>
            <div id="tokenResultMeta" style="font-size:12px;color:var(--muted);line-height:1.6"></div>
            <div class="modal-footer">
              <button class="btn primary" data-act="closeTokenModal">Done &mdash; I've stored it</button>
            </div>
          </div>

        </div>
      </div>
      <div id="grant-overlay" data-overlay="flex" data-dismiss="closeGrantModal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:50;align-items:center;justify-content:center">
        <div style="background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:24px;width:700px;max-width:95vw;max-height:90vh;overflow:auto">
          <h2 style="font-size:15px;font-weight:600;margin-bottom:6px">New grant</h2>
          <p style="font-size:12px;color:var(--muted);margin-bottom:16px;line-height:1.5">
            A grant is scoped in three dimensions: <strong>who</strong> (a project, an executor, or a label selector),
            <strong>what</strong> (the allowlist below, which differs per kind), and <strong>how long</strong>. There is
            no "allow everything" default &mdash; an empty allowlist is rejected rather than read as unrestricted.
          </p>

          <div class="form-group">
            <label class="form-label" for="grantKind">Resource kind</label>
            <select class="form-select" id="grantKind" data-change="onGrantKindChange">
              <option value="github_pat">GitHub PAT &mdash; repository allowlist + permission subset</option>
              <option value="github_app">GitHub App &mdash; repository allowlist + permission subset</option>
              <option value="kubeconfig">Kubernetes &mdash; kubeconfig context + namespace</option>
              <option value="egress">Internet egress &mdash; host allowlist + byte quota</option>
              <option value="registry">Container registry &mdash; registry allowlist</option>
              <option value="env">Environment variables &mdash; key allowlist</option>
              <option value="egress_proxy">External egress proxy secret &mdash; host allowlist</option>
              <option value="local_repo">Local repository &mdash; repository allowlist</option>
              <option value="host_device">Host device &mdash; device allowlist</option>
              <option value="host_interface">Host network interface &mdash; interface allowlist</option>
            </select>
          </div>

          <div class="form-group" id="grantSecretGroup">
            <label class="form-label" for="grantSecret">Secret</label>
            <select class="form-select" id="grantSecret"></select>
            <div class="sec-hint" id="grantSecretHint" style="margin-top:6px"></div>
          </div>

          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="grantSubject">Subject (who may use it)</label>
              <input class="form-input" id="grantSubject" placeholder="project:/srv/app" data-input="previewGrantSubject">
              <div class="sec-hint" style="margin-top:6px">
                <code>project:/srv/app</code>, <code>executor:edge-01</code>, <code>label:region=eu,gpu=true</code>,
                or <code>any</code>. Matching is exact &mdash; no prefix fuzziness. A label selector reaches every
                executor the hub records with all of those labels.
              </div>
              <div id="grantSubjectMatches" aria-live="polite"></div>
            </div>
            <div class="form-group">
              <label class="form-label" for="grantTTL">Grant lifetime</label>
              <select class="form-select" id="grantTTL">
                <option value="60">1 hour</option>
                <option value="480">8 hours</option>
                <option value="1440" selected>24 hours (default)</option>
                <option value="10080">7 days</option>
                <option value="43200">30 days</option>
                <option value="129600">90 days (maximum)</option>
              </select>
              <div class="sec-hint" style="margin-top:6px">
                A lease lasts 15 minutes regardless and is renewed while work continues, so a revocation lands within
                one lease period rather than at the end of this.
              </div>
            </div>
          </div>

          <div class="sec-kindset" id="grantSet-github">
            <div class="form-group">
              <label class="form-label" for="grantRepos">Repository allowlist</label>
              <input class="form-input" id="grantRepos" placeholder="acme/*, acme/widgets">
              <div class="sec-hint" style="margin-top:6px">
                Comma-separated <code>owner/repo</code> globs; <code>*</code> does not cross the slash, so
                <code>acme/*</code> covers <code>acme/widgets</code> only. Use <code>*</code> alone to allow every
                repository &mdash; which is also the only case where a bare <code>GITHUB_TOKEN</code> is exported.
                Narrower grants are delivered as a git credential helper that releases the token per-repository.
              </div>
            </div>
            <div class="form-group">
              <label class="form-label" for="grantPermissions">Permission subset</label>
              <input class="form-input" id="grantPermissions" placeholder="contents:read, pull_requests:write">
              <div class="sec-hint" style="margin-top:6px">
                Enforced at cloop's own GitHub call sites. GitHub has no API to narrow an already-issued PAT, so this
                constrains what cloop will do with the token &mdash; not what the token is capable of. Mint the PAT
                with the narrowest scopes GitHub offers as well.
              </div>
            </div>
            <div class="form-group">
              <label class="form-label" for="grantBranches">Branches a push may target (optional)</label>
              <input class="form-input" id="grantBranches" placeholder="cloop/*, feature/**">
              <div class="sec-hint" style="margin-top:6px">
                Needs <code>contents:write</code>. Enforced only by the git proxy; on a hub without one the grant is
                delivered read-only (App) or not at all (PAT).
              </div>
            </div>
          </div>

          <div class="sec-kindset" id="grantSet-kubeconfig">
            <div class="form-row">
              <div class="form-group">
                <label class="form-label" for="grantContexts">Context allowlist</label>
                <input class="form-input" id="grantContexts" placeholder="prod-eu, staging">
              </div>
              <div class="form-group">
                <label class="form-label" for="grantNamespaces">Namespace allowlist</label>
                <input class="form-input" id="grantNamespaces" placeholder="team-a, team-a-ci">
              </div>
            </div>
            <div class="form-group">
              <label class="form-label" for="grantVerbs">Verb allowlist</label>
              <input class="form-input" id="grantVerbs" placeholder="leave blank for read-only &mdash; get, list, watch">
            </div>
            <div class="sec-hint">
              A context or namespace allowlist is required. The verb allowlist is optional, and blank means
              <strong>read-only</strong>: <code>get</code>, <code>list</code>, <code>watch</code>. Naming any other verb
              (<code>create</code>, <code>update</code>, <code>patch</code>, <code>delete</code>,
              <code>deletecollection</code>) is what authorises a write.
              <br><br>
              The delivered kubeconfig is <em>rewritten</em> to contain only the allowed contexts, so a cluster this
              grant excludes is unreachable by construction. The namespace and the verbs are not like that: a namespace
              in a kubeconfig is only the default <code>kubectl</code> uses when you omit <code>-n</code>, and a
              kubeconfig has no field for verbs at all. Both are enforced outside the sandbox by the
              <strong>Kubernetes access monitor</strong>, which reads every API request before the cluster credential is
              attached. With <code>executors.kube_guard</code> off they are recorded and audited but not enforced, and
              the cluster&rsquo;s own RBAC is the only limit &mdash; so bind that user to a Role that permits only what
              this grant is for.
            </div>
          </div>

          <div class="sec-kindset" id="grantSet-egress">
            <div class="form-group">
              <label class="form-label" for="grantHosts">Destination host allowlist</label>
              <input class="form-input" id="grantHosts" placeholder="api.github.com, *.npmjs.org">
              <div class="sec-hint" style="margin-top:6px">
                <code>*.example.com</code> matches subdomains only, not the apex &mdash; list the bare domain
                separately if you mean both.
              </div>
            </div>
            <div class="form-row">
              <div class="form-group">
                <label class="form-label" for="grantPorts">Ports</label>
                <input class="form-input" id="grantPorts" placeholder="80, 443">
              </div>
              <div class="form-group">
                <label class="form-label" for="grantSessionTTL">Session lifetime (minutes)</label>
                <input class="form-input" id="grantSessionTTL" type="number" min="1" max="1440" placeholder="15">
              </div>
            </div>
            <div class="form-row">
              <div class="form-group">
                <label class="form-label" for="grantMaxUp">Upload quota per session</label>
                <input class="form-input" id="grantMaxUp" placeholder="100m">
              </div>
              <div class="form-group">
                <label class="form-label" for="grantMaxDown">Download quota per session</label>
                <input class="form-input" id="grantMaxDown" placeholder="2g">
              </div>
            </div>
            <div class="form-group">
              <label class="form-label" for="grantCIDRs">Address allowlist (optional)</label>
              <input class="form-input" id="grantCIDRs" placeholder="10.0.0.0/8">
              <div class="sec-hint" style="margin-top:6px">
                The only way to reach a private address: cloop blocks loopback, private, and link-local destinations
                unless a prefix here covers them. Writing <code>169.254.169.254/32</code> out in full is deliberate
                &mdash; "let this sandbox reach the metadata service" should not be a checkbox.
              </div>
            </div>
          </div>

          <div class="sec-kindset" id="grantSet-registry">
            <div class="form-group">
              <label class="form-label" for="grantRegistries">Registry allowlist</label>
              <input class="form-input" id="grantRegistries" placeholder="ghcr.io, *.jfrog.io">
              <div class="sec-hint" style="margin-top:6px">
                The delivered docker config is filtered to these registries, so credentials for the others never
                reach the workload.
              </div>
            </div>
          </div>

          <div class="sec-kindset" id="grantSet-env">
            <div class="form-group">
              <label class="form-label" for="grantEnvKeys">Key allowlist (optional)</label>
              <input class="form-input" id="grantEnvKeys" placeholder="NPM_TOKEN, SENTRY_DSN">
              <div class="sec-hint" style="margin-top:6px">
                Leave empty to deliver every key the secret holds &mdash; safe here because an env secret's own keys
                are its scope, unlike the other kinds where an empty list is rejected.
              </div>
            </div>
          </div>

          <div class="sec-kindset" id="grantSet-egressproxy">
            <div class="form-group">
              <label class="form-label" for="grantProxyHosts">Allowed host list</label>
              <input class="form-input" id="grantProxyHosts" placeholder="api.github.com, *.npmjs.org">
              <div class="sec-hint" style="margin-top:6px">
                This kind carries its allowlist <em>to</em> the executor, whose network policy is the enforcement
                point. For an allowlist cloop itself enforces, use <strong>Internet egress</strong> above instead.
              </div>
            </div>
          </div>

          <div class="sec-kindset" id="grantSet-localrepo">
            <div class="form-group">
              <label class="form-label" for="grantLocalRepos">Repository allowlist</label>
              <input class="form-input" id="grantLocalRepos" placeholder="firmware, vendor-sdk">
              <div class="sec-hint" style="margin-top:6px">
                Names from the secret&rsquo;s repository inventory, not <code>owner/repo</code> globs.
              </div>
            </div>
          </div>

          <div class="sec-kindset" id="grantSet-hostdevice">
            <div class="form-group">
              <label class="form-label" for="grantDevices">Device allowlist</label>
              <input class="form-input" id="grantDevices" placeholder="serial0, gpu*">
              <div class="sec-hint" style="margin-top:6px">
                Handles from the secret&rsquo;s device inventory, matched case-sensitively.
                <code>*</code> opens every device in it; sandbox.yaml may narrow, never widen.
              </div>
            </div>
          </div>

          <div class="sec-kindset" id="grantSet-hostinterface">
            <div class="form-group">
              <label class="form-label" for="grantInterfaces">Interface allowlist</label>
              <input class="form-input" id="grantInterfaces" placeholder="dut, can*">
              <div class="sec-hint" style="margin-top:6px">
                A granted interface is <strong>moved</strong> into the sandbox, so the executor
                loses it for the run. Needs a container executor as root under
                <code>runc</code>/<code>crun</code>: a Kata or gVisor kernel never sees a link
                that arrives after the sandbox started.
              </div>
            </div>
          </div>

          <div class="sec-kindset" id="grantSet-writable">
            <div class="form-group">
              <label class="adv-label"><input type="checkbox" id="grantWritable"> Grant read-write access</label>
              <div class="sec-hint" style="margin-top:6px">Off means read-only.</div>
            </div>
          </div>

          <div class="form-group">
            <label class="form-label" for="grantScope">Label (optional)</label>
            <input class="form-input" id="grantScope" placeholder="ci">
            <div class="sec-hint" style="margin-top:6px">
              A free-form tag for grouping. It carries no authorisation weight, so editing it cannot widen the grant.
            </div>
          </div>

          <div id="grantError" style="font-size:12px;color:var(--red);margin-bottom:8px;display:none;white-space:pre-wrap"></div>
          <div class="modal-footer">
            <button class="btn" data-act="closeGrantModal">Cancel</button>
            <button class="btn primary" id="grantSubmitBtn" data-global-perm="secret.grant" data-act="submitGrant">Create grant</button>
          </div>
        </div>
      </div>
      <div id="request-overlay" data-overlay="flex" data-dismiss="closeRequestModal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:50;align-items:center;justify-content:center">
        <div style="background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:24px;width:700px;max-width:95vw;max-height:90vh;overflow:auto">
          <h2 style="font-size:15px;font-weight:600;margin-bottom:6px">Request access</h2>
          <p style="font-size:12px;color:var(--muted);margin-bottom:16px;line-height:1.5">
            Nothing is granted by filing this. A maintainer other than you decides, and they can shorten the
            lifetime but never widen the allowlist &mdash; so ask for the narrowest scope that does the job, and
            say what the job is.
          </p>

          <div class="form-group">
            <label class="form-label" for="requestSecret">Secret</label>
            <select class="form-select" id="requestSecret" data-change="onRequestSecretChange"></select>
            <div class="sec-hint" id="requestKindHint" style="margin-top:6px"></div>
          </div>

          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="requestSubject">Subject (who would use it)</label>
              <input class="form-input" id="requestSubject" placeholder="project:/srv/app">
              <div class="sec-hint" style="margin-top:6px">
                <code>project:/srv/app</code> or <code>executor:edge-01</code>. A maintainer may only approve a
                request aimed at one named project or executor; a fleet-wide subject needs an admin.
              </div>
            </div>
            <div class="form-group">
              <label class="form-label" for="requestTTL">Grant lifetime asked for</label>
              <select class="form-select" id="requestTTL">
                <option value="60">1 hour</option>
                <option value="480">8 hours</option>
                <option value="1440" selected>24 hours (default)</option>
                <option value="10080">7 days</option>
                <option value="43200">30 days</option>
              </select>
              <div class="sec-hint" style="margin-top:6px">
                A maintainer's approval is capped at 7 days regardless of what is asked. Longer needs an admin.
              </div>
            </div>
          </div>

          <div class="sec-kindset" id="requestSet-github">
            <div class="form-row">
              <div class="form-group">
                <label class="form-label" for="requestRepos">Repository allowlist</label>
                <input class="form-input" id="requestRepos" placeholder="acme/widgets">
              </div>
              <div class="form-group">
                <label class="form-label" for="requestPermissions">Permission subset</label>
                <input class="form-input" id="requestPermissions" placeholder="contents:read">
              </div>
            </div>
            <div class="form-group">
              <label class="form-label" for="requestBranches">Branches a push may target (optional)</label>
              <input class="form-input" id="requestBranches" placeholder="cloop/*">
            </div>
            <div class="sec-hint">
              Comma-separated <code>owner/repo</code> globs; <code>*</code> does not cross the slash. A repository
              allowlist is required &mdash; there is no "all repositories" default, only an explicit <code>*</code>,
              which a reviewer will read as one.
            </div>
          </div>

          <div class="sec-kindset" id="requestSet-kubeconfig">
            <div class="form-row">
              <div class="form-group">
                <label class="form-label" for="requestContexts">Context allowlist</label>
                <input class="form-input" id="requestContexts" placeholder="staging">
              </div>
              <div class="form-group">
                <label class="form-label" for="requestNamespaces">Namespace allowlist</label>
                <input class="form-input" id="requestNamespaces" placeholder="team-a">
              </div>
            </div>
            <div class="sec-hint">At least one of the two is required.</div>
          </div>

          <div class="sec-kindset" id="requestSet-registry">
            <div class="form-group">
              <label class="form-label" for="requestRegistries">Registry allowlist</label>
              <input class="form-input" id="requestRegistries" placeholder="ghcr.io">
            </div>
          </div>

          <div class="sec-kindset" id="requestSet-env">
            <div class="form-group">
              <label class="form-label" for="requestEnvKeys">Key allowlist (optional)</label>
              <input class="form-input" id="requestEnvKeys" placeholder="NPM_TOKEN">
              <div class="sec-hint" style="margin-top:6px">
                Leave empty to ask for every key the secret holds &mdash; safe here because an env secret's own
                keys are its scope.
              </div>
            </div>
          </div>

          <div class="sec-kindset" id="requestSet-egressproxy">
            <div class="form-group">
              <label class="form-label" for="requestProxyHosts">Allowed host list</label>
              <input class="form-input" id="requestProxyHosts" placeholder="api.github.com, *.npmjs.org">
            </div>
          </div>

          <div class="sec-kindset" id="requestSet-localrepo">
            <div class="form-group">
              <label class="form-label" for="requestLocalRepos">Repository allowlist</label>
              <input class="form-input" id="requestLocalRepos" placeholder="my-service">
              <div class="sec-hint" style="margin-top:6px">
                Names under the root the secret points at, not <code>owner/repo</code> globs.
              </div>
            </div>
          </div>

          <div class="sec-kindset" id="requestSet-hostdevice">
            <div class="form-group">
              <label class="form-label" for="requestDevices">Device allowlist</label>
              <input class="form-input" id="requestDevices" placeholder="serial0">
              <div class="sec-hint" style="margin-top:6px">
                Handles from the executor's device inventory. Matched case-sensitively.
              </div>
            </div>
          </div>

          <div class="sec-kindset" id="requestSet-hostinterface">
            <div class="form-group">
              <label class="form-label" for="requestInterfaces">Interface allowlist</label>
              <input class="form-input" id="requestInterfaces" placeholder="dut">
              <div class="sec-hint" style="margin-top:6px">
                Handles from the executor&rsquo;s interface inventory. A granted interface is
                moved into the sandbox, so the executor gives it up for the run.
              </div>
            </div>
          </div>

          <div class="sec-kindset" id="requestSet-writable">
            <div class="form-group">
              <label class="adv-label"><input type="checkbox" id="requestWritable"> Ask for read-write access</label>
              <div class="sec-hint" style="margin-top:6px">
                Read-only is the default and is usually enough: building against a checkout, grepping it, copying
                from it. Ask for write only if the work commits.
              </div>
            </div>
          </div>

          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="requestScope">Label (optional)</label>
              <input class="form-input" id="requestScope" placeholder="ci">
            </div>
            <div class="form-group">
              <label class="form-label" for="requestWait">Wait for a decision</label>
              <select class="form-select" id="requestWait">
                <option value="60">1 hour</option>
                <option value="480">8 hours</option>
                <option value="1440">24 hours</option>
                <option value="4320" selected>3 days (default)</option>
                <option value="10080">7 days</option>
                <option value="43200">30 days (maximum)</option>
              </select>
              <div class="sec-hint" style="margin-top:6px">
                After this the request expires undecided. It is a deadline on the reviewer, not on the grant.
              </div>
            </div>
          </div>

          <div class="form-group">
            <label class="form-label" for="requestJustification">Justification *</label>
            <textarea class="form-textarea" id="requestJustification" style="min-height:80px"
                      placeholder="What are you doing that needs this, and why this scope? e.g. &quot;CI for acme/widgets needs to push release tags; read-only is not enough for step 4.&quot;"></textarea>
            <div class="sec-hint" style="margin-top:6px">
              Required. This is what the reviewer decides on &mdash; an ask with no stated reason can only be
              rubber-stamped, which is the failure mode this whole queue exists to avoid.
            </div>
          </div>

          <div id="requestError" style="font-size:12px;color:var(--red);margin-bottom:8px;display:none;white-space:pre-wrap"></div>
          <div class="modal-footer">
            <button class="btn" data-act="closeRequestModal">Cancel</button>
            <button class="btn primary" id="requestSubmitBtn" data-global-perm="secret.request" data-act="submitRequest">File request</button>
          </div>
        </div>
      </div>
      <div id="share-overlay" data-overlay="flex" data-dismiss="closeShareModal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:50;align-items:center;justify-content:center">
        <div style="background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:24px;width:560px;max-width:95vw;max-height:90vh;overflow:auto">
          <h2 id="shareTitle" style="font-size:15px;font-weight:600;margin-bottom:6px;overflow-wrap:anywhere">Share a Claude credential</h2>
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px;line-height:1.5">
            The people you share it with can grant it to the projects they manage, and their runs then use it, so
            your Claude plan pays for their work. They never see its value on this hub, but a run can read the
            environment it is given: share it only with people you would trust with the token itself. You can stop
            sharing at any time. The grants they made of it are then revoked, and it is taken back from their
            running tasks.
          </p>
          <div id="shareBlocked" class="sec-hint" style="display:none;margin-bottom:12px"></div>
          <div class="form-label">Shared with</div>
          <div id="shareList" style="margin-bottom:14px"></div>
          <div id="shareForm">
            <div class="form-group">
              <label class="form-label" for="shareWith">Share with</label>
              <input class="form-input" id="shareWith" data-enter="submitShare" placeholder="colleague@example.com" autocomplete="off" spellcheck="false">
              <div class="sec-hint" style="margin-top:6px">The email they sign in to this hub with, or
                <code>sub:&lt;subject&gt;</code> when the identity provider releases no email.</div>
            </div>
          </div>
          <div id="shareError" style="font-size:12px;color:var(--red);margin-bottom:8px;display:none;white-space:pre-wrap"></div>
          <div class="modal-footer">
            <button class="btn" data-act="closeShareModal">Close</button>
            <button class="btn primary" id="shareSubmitBtn" data-global-perm="secret.own" data-act="submitShare">Share</button>
          </div>
        </div>
      </div>
      <div id="request-decide-overlay" data-overlay="flex" data-dismiss="closeRequestDecideModal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:50;align-items:center;justify-content:center">
        <div style="background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:24px;width:620px;max-width:95vw;max-height:90vh;overflow:auto">
          <h2 id="requestDecideTitle" style="font-size:15px;font-weight:600;margin-bottom:12px">Decide request</h2>
          <div id="requestDecideSummary" style="font-size:12px;line-height:1.6;padding:12px;border:1px solid var(--border);border-radius:var(--radius);margin-bottom:16px"></div>

          <div class="form-group" id="requestDecideTTLGroup">
            <label class="form-label" for="requestDecideTTL">Issue a shorter grant</label>
            <select class="form-select" id="requestDecideTTL">
              <option value="0" selected>as requested</option>
              <option value="60">1 hour</option>
              <option value="480">8 hours</option>
              <option value="1440">24 hours</option>
              <option value="10080">7 days</option>
            </select>
            <div class="sec-hint" style="margin-top:6px">
              This can only narrow. A longer value than the request asked for, or than your role may delegate, is
              clamped rather than honoured &mdash; approving is not a route to a grant you could not mint directly.
            </div>
          </div>

          <div class="form-group">
            <label class="form-label" for="requestDecideNote">Note</label>
            <textarea class="form-textarea" id="requestDecideNote" style="min-height:70px"
                      placeholder="e.g. &quot;Narrowed to acme/widgets; ask again with a repo list if you need the org.&quot;"></textarea>
            <div class="sec-hint" id="requestDecideNoteHint" style="margin-top:6px"></div>
          </div>

          <div id="requestDecideError" style="font-size:12px;color:var(--red);margin-bottom:8px;display:none;white-space:pre-wrap"></div>
          <div class="modal-footer">
            <button class="btn" data-act="closeRequestDecideModal">Cancel</button>
            <button class="btn primary" id="requestDecideSubmitBtn" data-global-perm="secret.grant" data-act="submitDecision">Approve</button>
          </div>
        </div>
      </div>`);
  };
})();
