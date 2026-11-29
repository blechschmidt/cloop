// The invitation page's script (Task 20523), served as an asset of its own:
// the hub's policy runs no inline script and no inline handler, so
// invite.html carries markup only and everything it does is wired here.
//
// The token arrives in the link's fragment. It is kept in this tab's session
// storage — which survives the round trip through the identity provider — and
// taken out of the address bar at once, so it is in no URL the browser sends
// anywhere and in no history entry. It reaches the hub only in the body of a
// POST.
//
// Every string the hub returns is put on the page with textContent: a
// customer's name is whatever an administrator typed.
(function() {
'use strict';

var KEY = 'cloop_invite';
var TRIES = 'cloop_invite_signin';
var PREFIX = 'cloop_inv1_';
var $ = function(id) { return document.getElementById(id); };
var token = '';
var busy = false;

function setStatus(text, kind) {
  var el = $('status');
  el.textContent = text || '';
  el.className = kind || '';
}

function lead(text) { $('lead').textContent = text || ''; }

function errorMessage(body, fallback) {
  if (body && typeof body.error === 'string' && body.error) return body.error;
  if (body && body.error && typeof body.error.message === 'string') return body.error.message;
  return fallback;
}

function post(path, payload) {
  return fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
    body: JSON.stringify(payload)
  }).then(function(resp) {
    return resp.text().then(function(text) {
      var body = null;
      try { body = text ? JSON.parse(text) : null; } catch (e) { body = null; }
      return { status: resp.status, body: body };
    });
  });
}

function store(get) {
  try {
    if (get) return window.sessionStorage.getItem(KEY) || '';
    window.sessionStorage.removeItem(KEY);
    window.sessionStorage.removeItem(TRIES);
  } catch (e) { /* storage refused: the token lives only in this page */ }
  return '';
}

// takeToken reads the token from the fragment, or from the tab's storage when
// the page came back from signing in, and drops the fragment.
function takeToken() {
  var hash = (window.location.hash || '').replace(/^#/, '');
  if (hash.indexOf('t=') === 0) hash = hash.slice(2);
  if (hash.indexOf(PREFIX) === 0) {
    try { window.sessionStorage.setItem(KEY, hash); } catch (e) { /* keep it in memory */ }
    if (window.history && window.history.replaceState) {
      window.history.replaceState(null, '', window.location.pathname);
    }
    return hash;
  }
  return store(true);
}

function signIn() {
  var tries = 0;
  try { tries = parseInt(window.sessionStorage.getItem(TRIES) || '0', 10) || 0; } catch (e) { tries = 9; }
  if (tries >= 2) {
    lead('Sign in as the address this invitation was sent to, then come back to this page.');
    $('signin').hidden = false;
    return;
  }
  try { window.sessionStorage.setItem(TRIES, String(tries + 1)); } catch (e) { /* ignore */ }
  lead('Taking you to sign in…');
  window.location.assign('/auth/login?return=' + encodeURIComponent('/invite'));
}

function until(iso) {
  var t = Date.parse(iso || '');
  if (!isFinite(t)) return '';
  return new Date(t).toLocaleString();
}

function roleLabel(role) {
  return role === 'customer.admin' ? 'Administrator (customer.admin)' : 'Member (customer.member)';
}

function render(v) {
  var c = v.customer || {};
  var name = c.name || c.slug || 'a customer';
  $('signin').hidden = true;
  if (!v.for_you) {
    $('title').textContent = 'This invitation is for someone else';
    lead('It was sent to ' + (v.email || 'another address') + ', and you are signed in as ' + (v.you || 'somebody else') +
      '. Sign out, open the link again, and sign in as the address it was sent to.');
    $('switch').hidden = false;
    return;
  }
  $('title').textContent = 'Join ' + name;
  $('customer').textContent = name;
  $('role').textContent = roleLabel(v.role);
  $('email').textContent = v.email || '';
  $('by').textContent = v.invited_by || '—';
  $('until').textContent = until(v.expires_at) || '—';
  $('you').textContent = v.you || '';
  switch (v.status) {
  case 'accepted':
    lead('This invitation was used already. Each invitation works once.');
    store(false);
    $('done').hidden = false;
    return;
  case 'revoked':
    lead('This invitation was withdrawn, or replaced by a newer one. Ask ' + name + '’s administrator for a new link.');
    store(false);
    return;
  case 'void':
    lead('The administrator who sent this invitation no longer administers ' + name + '. Ask its administrators for a new link.');
    store(false);
    return;
  case 'expired':
    lead('This invitation has expired. Ask ' + name + '’s administrator for a new link.');
    store(false);
    return;
  }
  $('invitation').hidden = false;
  if (!v.acceptable) {
    lead(v.reason || 'This invitation cannot be accepted from your account.');
    $('accept').hidden = true;
    return;
  }
  lead(v.member ? 'You are in ' + name + ' already, as ' + v.member_role + '. Joining through this invitation keeps you there, ' +
    'at the stronger of the two roles.' : 'You were invited to join ' + name + ' on this hub.');
  if (v.confines) {
    $('confines').textContent = 'Joining ' + name + ' keeps you inside it. On this hub you will reach ' + name +
      '’s projects and nothing else, including the projects you can open today. Leaving again takes a hub ' +
      'administrator: if ' + name + '’s administrators take you off, you keep no access until one lets you go.';
    $('confines').hidden = false;
  }
}

function lookup() {
  if (!token) {
    $('title').textContent = 'No invitation here';
    lead('This page opens the link from an invitation. Open the link from your invitation again; ' +
      'if it still does not work, ask for a new one.');
    return;
  }
  post('/api/invitations/lookup', { token: token }).then(function(r) {
    if (r.status === 401) { signIn(); return; }
    if (r.status === 404) {
      $('title').textContent = 'This invitation does not work';
      lead(errorMessage(r.body, 'The link opens no invitation. It may have been mistyped, or replaced by a newer one.'));
      store(false);
      return;
    }
    if (r.status !== 200 || !r.body) {
      lead('');
      setStatus(errorMessage(r.body, 'The hub could not read this invitation (' + r.status + ').'), 'bad');
      return;
    }
    try { window.sessionStorage.removeItem(TRIES); } catch (e) { /* ignore */ }
    render(r.body);
  }).catch(function() {
    setStatus('The hub could not be reached. Check your connection and reload this page.', 'bad');
  });
}

function accept() {
  if (busy || !token) return;
  busy = true;
  $('accept').disabled = true;
  setStatus('Joining…', '');
  post('/api/invitations/accept', { token: token }).then(function(r) {
    busy = false;
    if (r.status === 200 && r.body) {
      var c = r.body.customer || {};
      store(false);
      $('invitation').hidden = true;
      $('title').textContent = 'You joined ' + (c.name || c.slug || 'the customer');
      lead('You are ' + roleLabel(r.body.role).toLowerCase() + ' of ' + (c.name || c.slug) + '.');
      setStatus('Done.', 'good');
      $('done').hidden = false;
      return;
    }
    if (r.status === 401) { signIn(); return; }
    $('accept').disabled = false;
    setStatus(errorMessage(r.body, 'Joining failed (' + r.status + ').'), 'bad');
  }).catch(function() {
    busy = false;
    $('accept').disabled = false;
    setStatus('The hub could not be reached. Try again.', 'bad');
  });
}

function signOut() {
  post('/auth/logout', {}).then(function(r) {
    var to = r.body && r.body.redirect;
    window.location.assign(to || '/invite');
  }).catch(function() { window.location.assign('/invite'); });
}

document.addEventListener('DOMContentLoaded', function() {
  $('accept').addEventListener('click', accept);
  $('signin-btn').addEventListener('click', function() {
    try { window.sessionStorage.removeItem(TRIES); } catch (e) { /* ignore */ }
    signIn();
  });
  $('signout').addEventListener('click', signOut);
  token = takeToken();
  lookup();
});
})();
