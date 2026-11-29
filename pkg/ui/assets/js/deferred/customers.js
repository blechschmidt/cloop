// ── Settings → Customer (Task 20523) ─────────────────────────────────────────
//
// A customer's own administration: its people and their roles, the
// invitations that bring people in, and its teams — who is on each, and which
// of the customer's projects each is shared with. A customer's administrator
// (customer.admin) sees their own customer and nothing else; a hub
// administrator picks any customer. Everything here is read from and written to
// /api/customers/{id}/members, /invitations and /teams, which refuse anybody
// else whatever this page shows.
//
// Fetched only when Settings opens for somebody who keeps a customer
// (settings.js, loadCustomer), so it costs the first paint nothing. It draws
// into the section settings.js mounts and routes its own controls: the
// Settings tab sends data-act to the Settings panel's functions, so these use
// data-cu, data-cu-change and data-cu-enter, delegated from the section. It
// runs outside the dashboard's IIFE, is handed the helpers it calls, and puts
// only its factory on window.
//
// Every string the hub returns is escaped before it is drawn: a team's or a
// customer's name is whatever somebody typed. An invitation's link is shown
// once, when it is made — the hub keeps only a hash of its token.
(function () {
  'use strict';

  window.cloopCustomersPanel = function (h) {
    const ROLE = {
      'customer.admin': 'administrator',
      'customer.member': 'member',
    };
    const PROJECT_ROLE = {
      viewer: 'reads the project',
      operator: 'also runs it and changes its tasks',
      maintainer: 'also shares it and changes its settings',
      admin: 'everything on the project',
    };
    const st = {list: [], hub: false, cur: '', members: null, teams: null, invitations: null, link: null};
    const el = id => document.getElementById(id);
    const sec = () => el('customerSection');
    const cur = () => st.list.find(c => c.id === st.cur) || {};
    const base = () => '/api/customers/' + encodeURIComponent(st.cur);
    const muted = 'font-size:12px;color:var(--muted)';
    let wired = false;

    function note(text, bad) {
      const n = el('cuNote');
      if (!n) return;
      n.textContent = text || '';
      n.style.color = bad ? 'var(--red)' : 'var(--muted)';
    }

    // fail reports a refused or failed request; api() rejects a 401/403 and
    // resolves every other error with its body.
    function fail(what) {
      return err => note('Could not ' + what + ': ' + ((err && (err.message || err.error)) || err), true);
    }

    // ok turns an error body into a rejection.
    function ok(d) {
      if (!d || d.error) throw new Error((d && (d.error.message || d.error)) || 'no answer');
      return d;
    }

    function wire() {
      const root = sec();
      if (!root || wired) return;
      wired = true;
      const route = (attr, e) => {
        const t = e.target.closest && e.target.closest('[' + attr + ']');
        if (!t || !root.contains(t)) return;
        const fn = FNS[t.getAttribute(attr)];
        if (typeof fn === 'function') fn.call(t, t.dataset.arg, e);
      };
      root.addEventListener('click', e => route('data-cu', e));
      root.addEventListener('change', e => route('data-cu-change', e));
      root.addEventListener('keydown', e => {
        if (e.key !== 'Enter' || e.shiftKey || e.isComposing) return;
        const t = e.target.closest && e.target.closest('[data-cu-enter]');
        if (!t) return;
        e.preventDefault();
        const fn = FNS[t.getAttribute('data-cu-enter')];
        if (typeof fn === 'function') fn.call(t, t.dataset.arg, e);
      });
    }

    // load draws the section for the customers the caller keeps: list is
    // GET /api/customers's, narrowed by settings.js; hub says the caller is a
    // hub administrator.
    function load(list, hub) {
      st.list = Array.isArray(list) ? list : [];
      st.hub = !!hub;
      if (!st.list.some(c => c.id === st.cur)) st.cur = st.list.length ? st.list[0].id : '';
      wire();
      skeleton();
      return refresh();
    }

    function refresh() {
      if (!st.cur) return Promise.resolve();
      const id = st.cur;
      return Promise.all([
        h.api(base() + '/members').then(ok),
        h.api(base() + '/teams').then(ok),
        h.api(base() + '/invitations').then(ok),
      ]).then(([members, teams, invitations]) => {
        if (id !== st.cur) return;
        st.members = members;
        st.teams = teams;
        st.invitations = invitations;
        renderPeople();
        renderInvitations();
        renderTeams();
      }).catch(fail('read the customer'));
    }

    function skeleton() {
      const root = el('customerBody');
      if (!root) return;
      const c = cur();
      const badge = el('customerBadge');
      if (badge) {
        badge.textContent = c.name ? c.name + ' · ' + c.status : '';
        badge.className = 'badge ' + (c.status === 'active' ? 'running' : 'paused');
      }
      const picker = st.list.length > 1
        ? '<div class="form-row"><label for="cuPick">Customer</label><select id="cuPick" class="form-input form-select" ' +
          'data-cu-change="pick" style="max-width:320px">' + st.list.map(x => '<option value="' + h.esc(x.id) + '"' +
          (x.id === st.cur ? ' selected' : '') + '>' + h.esc(x.name || x.slug) + '</option>').join('') + '</select></div>'
        : '';
      const who = st.hub ? 'You administer this hub, so you keep every customer.'
        : 'You are an administrator of ' + h.esc(c.name || c.slug || 'this customer') + '. You see this customer and nothing of any other.';
      root.innerHTML = picker +
        '<p style="' + muted + ';margin-bottom:12px">' + who + '</p>' +
        '<h4 style="margin:12px 0 6px;font-size:13px">People</h4>' +
        '<div id="cuPeople" style="font-size:13px"></div>' +
        '<h4 style="margin:16px 0 6px;font-size:13px">Invite someone</h4>' +
        '<p style="' + muted + ';margin-bottom:8px">They get a link; they join when they open it and sign in as that address. ' +
          'Each link works once, and only for that address.</p>' +
        '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">' +
          '<input class="form-input" id="cuInviteEmail" type="email" autocomplete="off" spellcheck="false" placeholder="name@example.com" ' +
            'aria-label="Email address to invite" data-cu-enter="invite" style="flex:1 1 200px;min-width:0">' +
          '<select class="form-input form-select" id="cuInviteRole" aria-label="Role" style="width:auto">' +
            '<option value="customer.member">member</option><option value="customer.admin">administrator</option></select>' +
          '<select class="form-input form-select" id="cuInviteDays" aria-label="Open for" style="width:auto">' +
            '<option value="24">1 day</option><option value="168" selected>7 days</option><option value="720">30 days</option></select>' +
          '<button class="btn" data-cu="invite">Invite</button>' +
        '</div>' +
        '<div id="cuLink" style="display:none;margin-top:10px"></div>' +
        '<h4 style="margin:16px 0 6px;font-size:13px">Invitations</h4>' +
        '<div id="cuInvitations" style="font-size:13px"></div>' +
        '<h4 style="margin:16px 0 6px;font-size:13px">Teams</h4>' +
        '<p style="' + muted + ';margin-bottom:8px">Share this customer’s projects with a team, or with everyone in it, ' +
          'at a role. A team holds this customer’s people only, and is shared only with this customer’s projects.</p>' +
        '<datalist id="cuPeopleList"></datalist>' +
        '<div id="cuTeams"></div>' +
        '<div style="padding-top:10px;border-top:1px solid var(--border);margin-top:10px">' +
          '<div style="font-weight:600;margin-bottom:6px;font-size:13px">Create a team</div>' +
          '<p style="' + muted + ';margin-bottom:6px">Its slug is <code>' + h.esc(c.slug || '') + '.</code> and a name of ' +
            'lowercase letters, digits, "-" and "_": this customer\u2019s own part of the hub\u2019s team names.</p>' +
          '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">' +
            '<input class="form-input" id="cuTeamSlug" autocomplete="off" spellcheck="false" maxlength="63" placeholder="slug, e.g. payments" ' +
              'aria-label="Team slug" style="flex:1 1 140px;min-width:0">' +
            '<input class="form-input" id="cuTeamName" autocomplete="off" maxlength="100" placeholder="Name" aria-label="Team name" ' +
              'data-cu-enter="createTeam" style="flex:1 1 140px;min-width:0">' +
            '<button class="btn" data-cu="createTeam">Create team</button>' +
          '</div>' +
        '</div>' +
        '<h4 style="margin:16px 0 6px;font-size:13px">Roles</h4>' +
        '<dl class="cu-roles" style="font-size:12px;margin:0">' +
          '<dt><b>administrator</b> <span class="sec-count">customer.admin</span></dt><dd style="margin:0 0 6px">keeps this customer’s people, ' +
            'teams and invitations, and shares its projects with its teams. Nothing outside the customer.</dd>' +
          '<dt><b>member</b> <span class="sec-count">customer.member</span></dt><dd style="margin:0 0 6px">reaches the customer’s projects shared ' +
            'with them, with a team they are on, or with everyone in the customer.</dd>' +
          Object.keys(PROJECT_ROLE).map(r => '<dt>project <b>' + r + '</b></dt><dd style="margin:0 0 6px">' + PROJECT_ROLE[r] + '</dd>').join('') +
        '</dl>' +
        '<div id="cuNote" style="font-size:12px;color:var(--muted);margin-top:8px;white-space:pre-wrap;overflow-wrap:anywhere"></div>';
    }

    function renderPeople() {
      const box = el('cuPeople');
      const d = st.members;
      if (!box || !d) return;
      const mine = d.manager === 'hub';
      const rows = (d.members || []).map(m => {
        const id = h.esc(m.identity);
        const role = m.you && !mine
          ? '<span class="sec-count">' + h.esc(ROLE[m.role] || m.role) + '</span>'
          : '<select class="form-input form-select" data-cu-change="setRole" data-arg="' + id + '" aria-label="Role of ' + id +
            '" style="width:auto;padding:2px 24px 2px 6px;font-size:12px">' +
            ['customer.member', 'customer.admin'].map(r => '<option value="' + r + '"' + (r === m.role ? ' selected' : '') + '>' +
              ROLE[r] + '</option>').join('') + '</select>';
        const remove = m.you && !mine ? '<span class="sec-count">you</span>'
          : '<button class="btn" data-cu="removePerson" data-arg="' + id + '" title="Take ' + id + ' off the customer">Remove</button>';
        return '<div class="feat-row cu-person" data-person="' + id + '">' +
          '<span style="flex:1 1 200px;min-width:0;overflow-wrap:anywhere">' + id + '</span>' +
          '<div class="feat-actions" style="align-items:center">' + role + remove + '</div></div>';
      });
      // Taken off by an administrator of the customer: held, reaching
      // nothing, until a hub administrator lets them go.
      (d.held || []).forEach(x => {
        const id = h.esc(x.identity);
        rows.push('<div class="feat-row cu-held" data-held="' + id + '">' +
          '<span style="flex:1 1 200px;min-width:0;overflow-wrap:anywhere">' + id +
          ' <span class="sec-count">held: reaches nothing until a hub administrator lets them go</span></span>' +
          (mine ? '<div class="feat-actions"><button class="btn" data-cu="releasePerson" data-arg="' + id + '">Let go</button></div>' : '') +
          '</div>');
      });
      const follows = [];
      if (d.idp_group) follows.push('everyone whose sign-in carries the group ' + h.esc(d.idp_group));
      if (d.scim_group) follows.push('everyone provisioned into ' + h.esc(d.scim_group));
      box.innerHTML = (rows.join('') || '<p style="' + muted + '">Nobody by name yet.</p>') +
        (follows.length ? '<p style="' + muted + ';margin-top:6px">Also in it: ' + follows.join(', and ') + ' (as members).</p>' : '') +
        (mine ? '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:8px">' +
          '<input class="form-input" id="cuAddPerson" autocomplete="off" spellcheck="false" placeholder="Email, or sub:&lt;subject&gt;" ' +
          'aria-label="Person to add by name" data-cu-enter="addPerson" style="flex:1 1 200px;min-width:0">' +
          '<button class="btn" data-cu="addPerson">Add by name</button></div>' : '');
      const list = el('cuPeopleList');
      if (list) list.innerHTML = (d.members || []).map(m => '<option value="' + h.esc(m.identity) + '"></option>').join('');
    }

    function when(iso) {
      const t = Date.parse(iso || '');
      return isFinite(t) ? new Date(t).toLocaleDateString() : '';
    }

    function renderInvitations() {
      const box = el('cuInvitations');
      const d = st.invitations;
      if (!box || !d) return;
      const list = d.invitations || [];
      box.innerHTML = list.length ? list.map(i => {
        const state = i.status === 'pending' ? 'open until ' + when(i.expires_at)
          : i.status === 'accepted' ? 'joined ' + when(i.accepted_at)
          : i.status === 'void' ? 'void: its sender left' : i.status;
        return '<div class="feat-row cu-invite" data-invitation="' + h.esc(i.id) + '">' +
          '<span style="flex:1 1 200px;min-width:0;overflow-wrap:anywhere">' + h.esc(i.email) +
            ' <span class="sec-count">' + h.esc(ROLE[i.role] || i.role) + '</span></span>' +
          '<div class="feat-actions" style="align-items:center">' +
          '<span class="badge ' + (i.status === 'pending' ? 'running' : i.status === 'accepted' ? 'complete' : 'unknown') + '">' + h.esc(state) + '</span>' +
          (i.status === 'pending' ? '<button class="btn" data-cu="withdraw" data-arg="' + h.esc(i.id) + '">Withdraw</button>' : '') +
          '</div></div>';
      }).join('') : '<p style="' + muted + '">No invitations yet.</p>';
    }

    function projectName(path) {
      const p = ((st.teams && st.teams.projects) || []).find(x => x.path === path);
      return p ? p.name : path;
    }

    function renderTeams() {
      const box = el('cuTeams');
      const d = st.teams;
      if (!box || !d) return;
      const projects = d.projects || [];
      const roles = d.roles || ['viewer'];
      box.innerHTML = (d.teams || []).map(t => {
        const slug = h.esc(t.slug);
        const shared = (t.projects || []).map(p => '<span class="feat-opt" style="display:inline-flex;gap:4px;align-items:center;max-width:100%">' +
          '<span style="overflow-wrap:anywhere">' + h.esc(p.name || projectName(p.path)) + '</span> <span class="sec-count">' + h.esc(p.role) + '</span>' +
          '<button class="btn" style="padding:0 6px;font-size:11px" data-cu="unshare" data-arg="' + slug + '" data-project="' + h.esc(p.path) +
          '" title="Stop sharing ' + h.esc(p.name || p.path) + ' with ' + h.esc(t.name) + '">&times;</button></span>').join(' ');
        const people = t.builtin ? '<span style="' + muted + '">everyone in the customer</span>'
          : (t.members || []).map(m => '<span class="feat-opt" style="display:inline-flex;gap:4px;align-items:center;max-width:100%">' +
            '<span style="overflow-wrap:anywhere">' + h.esc(m.identity) + '</span><button class="btn" style="padding:0 6px;font-size:11px" data-cu="dropMember" data-arg="' + slug +
            '" data-identity="' + h.esc(m.identity) + '" title="Take ' + h.esc(m.identity) + ' off ' + h.esc(t.name) + '">&times;</button></span>').join(' ') ||
            '<span class="sec-count">nobody by name</span>';
        const follows = [t.idp_group ? 'group ' + h.esc(t.idp_group) : '', t.scim_group ? 'provisioned group ' + h.esc(t.scim_group) : '']
          .filter(Boolean).join(', ');
        const share = projects.length
          ? '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:6px">' +
            '<select class="form-input form-select" data-share-project="' + slug + '" aria-label="Project to share with ' + h.esc(t.name) +
            '" style="flex:1 1 180px;min-width:0">' + projects.map(p => '<option value="' + h.esc(p.path) + '">' + h.esc(p.name) + '</option>').join('') +
            '</select><div class="feat-actions" style="align-items:center"><select class="form-input form-select" data-share-role="' + slug +
            '" aria-label="Role" style="width:auto">' + roles.map(r => '<option value="' + h.esc(r) + '">' + h.esc(r) + '</option>').join('') +
            '</select><button class="btn" data-cu="share" data-arg="' + slug + '">Share</button></div></div>'
          : '<p style="' + muted + ';margin-top:6px">This customer has no project to share yet.</p>';
        return '<div class="feat-row cu-team" data-team="' + slug + '" style="display:block">' +
          '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:4px">' +
            '<span style="font-weight:600;overflow-wrap:anywhere;flex:1 1 200px;min-width:0">' + h.esc(t.name || t.slug) +
              (t.builtin ? '' : ' <span class="sec-count">' + slug + '</span>') + '</span>' +
            '<div class="feat-actions" style="align-items:center">' + (t.builtin ? '<span class="badge unknown">built in</span>'
              : '<button class="btn" data-cu="renameTeam" data-arg="' + slug + '">Rename</button>' +
                '<button class="btn danger" data-cu="deleteTeam" data-arg="' + slug + '">Delete</button>') + '</div>' +
          '</div>' +
          (t.description ? '<div style="' + muted + ';margin-bottom:4px">' + h.esc(t.description) + '</div>' : '') +
          (follows ? '<div style="' + muted + ';margin-bottom:4px">Also on it: everyone in ' + follows + '.</div>' : '') +
          '<div style="font-size:12px;margin-bottom:4px">People: ' + people + '</div>' +
          (t.builtin ? '' : '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:4px">' +
            '<input class="form-input" list="cuPeopleList" data-team-add="' + slug + '" data-cu-enter="addMember" data-arg="' + slug +
            '" autocomplete="off" spellcheck="false" placeholder="Someone in the customer" aria-label="Person to add to ' + h.esc(t.name) +
            '" style="flex:1 1 180px;min-width:0"><button class="btn" data-cu="addMember" data-arg="' + slug + '">Add</button></div>') +
          '<div style="font-size:12px">Shared with: ' + (shared || '<span class="sec-count">no project</span>') + '</div>' + share +
          '</div>';
      }).join('');
    }

    function after(msg) {
      return d => { ok(d); if (msg) h.toast(msg, 'ok'); note(''); return refresh(); };
    }

    const FNS = {
      pick() {
        st.cur = this.value;
        st.link = null;
        skeleton();
        return refresh();
      },
      setRole(identity) {
        const role = this.value;
        return h.api(base() + '/members', {identity, role}).then(after(identity + ' is now ' + (ROLE[role] || role)))
          .catch(fail('change ' + identity + '’s role'));
      },
      removePerson(identity) {
        const held = st.members && st.members.manager !== 'hub';
        if (!confirm('Take ' + identity + ' off ' + (cur().name || 'the customer') + '? They lose its projects at once, ' +
            'unless they are in it through its group.' + (held ? ' They reach nothing else on this hub either until a hub ' +
            'administrator lets them go.' : ''))) return;
        return h.apiMethod('DELETE', base() + '/members?identity=' + encodeURIComponent(identity))
          .then(after('Removed ' + identity)).catch(fail('remove ' + identity));
      },
      releasePerson(identity) {
        if (!confirm('Let ' + identity + ' go? They then hold what this hub gives people in no customer.')) return;
        return h.apiMethod('DELETE', base() + '/members?identity=' + encodeURIComponent(identity))
          .then(after('Let ' + identity + ' go')).catch(fail('let ' + identity + ' go'));
      },
      addPerson() {
        const input = el('cuAddPerson');
        const identity = ((input && input.value) || '').trim();
        if (!identity) { note('Enter the email, or sub:<subject>, of the person to add.', true); return; }
        return h.api(base() + '/members', {identity, role: 'customer.member'}).then(after('Added ' + identity))
          .catch(fail('add ' + identity));
      },
      invite() {
        const email = (el('cuInviteEmail').value || '').trim();
        if (!email) { note('Enter the email address to invite.', true); return; }
        const role = el('cuInviteRole').value;
        const hours = parseInt(el('cuInviteDays').value, 10) || 0;
        return h.api(base() + '/invitations', {email, role, expires_in_hours: hours}).then(d => {
          ok(d);
          el('cuInviteEmail').value = '';
          showLink(d);
          note('');
          return refresh();
        }).catch(fail('invite ' + email));
      },
      copyLink() {
        const input = el('cuLinkURL');
        if (!input) return;
        const done = () => h.toast('Link copied', 'ok');
        if (navigator.clipboard && navigator.clipboard.writeText) {
          return navigator.clipboard.writeText(input.value).then(done, () => { input.select(); });
        }
        input.select();
      },
      withdraw(id) {
        if (!confirm('Withdraw this invitation? Its link stops working.')) return;
        return h.apiMethod('DELETE', base() + '/invitations/' + encodeURIComponent(id)).then(after('Invitation withdrawn'))
          .catch(fail('withdraw the invitation'));
      },
      createTeam() {
        const slug = (el('cuTeamSlug').value || '').trim().toLowerCase();
        const name = (el('cuTeamName').value || '').trim();
        if (!slug) { note('Give the team a name for its slug: lowercase letters, digits, "-" and "_".', true); return; }
        return h.api(base() + '/teams', {slug, name}).then(d => {
          ok(d);
          el('cuTeamSlug').value = '';
          el('cuTeamName').value = '';
          h.toast('Team ' + (d.slug || slug) + ' created', 'ok');
          note('');
          return refresh();
        }).catch(fail('create the team'));
      },
      renameTeam(slug) {
        const t = ((st.teams && st.teams.teams) || []).find(x => x.slug === slug);
        const name = prompt('Name of ' + slug, (t && t.name) || slug);
        if (name === null) return;
        return h.apiMethod('PATCH', base() + '/teams/' + encodeURIComponent(slug), {name}).then(after('Team ' + slug + ' saved'))
          .catch(fail('rename ' + slug));
      },
      deleteTeam(slug) {
        const t = ((st.teams && st.teams.teams) || []).find(x => x.slug === slug);
        const n = t && t.projects ? t.projects.length : 0;
        if (!confirm('Delete the team ' + slug + '? ' + (n ? 'It is shared with ' + n + ' project' + (n === 1 ? '' : 's') +
            ', and those shares end at once.' : 'No project is shared with it.'))) return;
        return h.apiMethod('DELETE', base() + '/teams/' + encodeURIComponent(slug)).then(after('Team ' + slug + ' deleted'))
          .catch(fail('delete ' + slug));
      },
      addMember(slug) {
        const input = document.querySelector('[data-team-add="' + slug + '"]');
        const identity = ((input && input.value) || '').trim();
        if (!identity) { note('Enter the email of someone in the customer to add to ' + slug + '.', true); return; }
        return h.api(base() + '/teams/' + encodeURIComponent(slug) + '/members', {identity})
          .then(after('Added ' + identity + ' to ' + slug)).catch(fail('add ' + identity + ' to ' + slug));
      },
      dropMember(slug) {
        const identity = this.dataset.identity;
        if (!identity || !confirm('Take ' + identity + ' off ' + slug + '? They lose every project they reach only through it, at once.')) return;
        return h.apiMethod('DELETE', base() + '/teams/' + encodeURIComponent(slug) + '/members?identity=' + encodeURIComponent(identity))
          .then(after('Removed ' + identity + ' from ' + slug)).catch(fail('remove ' + identity));
      },
      share(slug) {
        const project = (document.querySelector('[data-share-project="' + slug + '"]') || {}).value;
        const role = (document.querySelector('[data-share-role="' + slug + '"]') || {}).value;
        if (!project) return;
        return h.api(base() + '/teams/' + encodeURIComponent(slug) + '/projects', {project, role})
          .then(after('Shared ' + projectName(project) + ' as ' + role)).catch(fail('share the project'));
      },
      unshare(slug) {
        const path = this.dataset.project;
        if (!path || !confirm('Stop sharing ' + projectName(path) + ' with this team?')) return;
        return h.apiMethod('DELETE', base() + '/teams/' + encodeURIComponent(slug) + '/projects?project=' + encodeURIComponent(path))
          .then(after('Stopped sharing ' + projectName(path))).catch(fail('stop sharing'));
      },
    };

    // showLink puts the new invitation's link on the page, once: the hub
    // keeps no copy of its token.
    function showLink(d) {
      const box = el('cuLink');
      if (!box) return;
      box.style.display = '';
      box.innerHTML = '<label class="form-label" for="cuLinkURL">Send this link to ' + h.esc(d.invitation.email) +
        ' (shown once; it works once, for that address)</label>' +
        '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">' +
        '<input class="form-input" id="cuLinkURL" readonly value="' + h.esc(d.url) + '" style="flex:1 1 220px;min-width:0;font-family:monospace;font-size:12px">' +
        '<button class="btn" data-cu="copyLink">Copy</button></div>';
    }

    return {load, refresh};
  };
})();
