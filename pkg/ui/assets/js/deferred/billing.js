// ── Billing tab (Task 20530) ────────────────────────────────────────────────
//
// What each customer spends, for the people who answer for it. A hub
// administrator sees the Customers view: every customer's month so far, split
// into models, the hub's own executor time and the cloud cost of the
// customer's own nodes (as the hub estimated it, and as the cloud billed it),
// against its budget, with how it is billed, its pools and their live nodes,
// and what the cloud billed that no customer could be given. Pressing a
// customer opens its Billing view. A customer's administrator sees only that
// view, of their own customer: spend by day, project and pool over a period,
// each dedicated node's cost with the cloud's own references, the budget and
// its alerts, the invoices with links to the billing system's pages, and an
// export. Anybody else is not offered the tab (/api/me says which face).
//
// Nothing here polls. The hub pushes each dashboard the figures its identity
// may see as they change (billing messages, billing_push.go); a push redraws
// what it carries, and re-reads a period's usage only when the period
// reaches today. Every string the hub sends is escaped before it is drawn:
// names, slugs and resource IDs are whatever somebody typed or the cloud said.
//
// Fetched on the tab's first open, like every deferred tab (static.go), so a
// first paint carries nothing of it. It runs outside the dashboard's IIFE, is
// handed the helpers it calls, and puts only its factory on window.
(function () {
  'use strict';

  window.cloopBillingPanel = function (h) {
    const {api, apiMethod, esc, toast} = h;
    const el = id => document.getElementById(id);
    const st = {
      face: '', overview: null, mine: [], cur: '', summary: null, usage: null, invoices: null, invoicesFor: '',
      preset: 'mtd', from: '', to: '', by: 'kind', seq: 0, usageSeq: 0, refetch: null, withdrawn: false,
      // pushes counts the pushes received; pushed is the last one's summary of
      // the customer on screen. A read that was answered before a push
      // arrived must not put older figures back over it.
      pushes: 0, pushed: null, asked: new Set(),
    };

    // ── formatting ──────────────────────────────────────────────────────────

    // moneyText is an amount as plain text; money is the same for HTML. The
    // currency is the cloud's or the billing system's code, never markup: a
    // code Intl does not know is shown as it came, escaped.
    function moneyText(v, cur) {
      const n = Number(v) || 0;
      cur = String(cur || 'USD').toUpperCase();
      if (n !== 0 && Math.abs(n) < 0.01) return (n < 0 ? '−' : '') + '<' + moneyText(0.01, cur);
      try {
        return new Intl.NumberFormat(undefined, {style: 'currency', currency: cur, maximumFractionDigits: 2}).format(n);
      } catch (_) {
        return cur + ' ' + n.toFixed(2);
      }
    }
    const money = (v, cur) => esc(moneyText(v, cur));
    const usd = v => money(v, 'USD');
    const usdText = v => moneyText(v, 'USD');
    // moneys lists amounts in several currencies: "€12.30 + $4.00".
    function moneys(list) {
      if (!list || !list.length) return money(0, 'USD');
      return list.map(m => money(m.amount, m.currency)).join(' + ');
    }
    const num = v => (Number(v) || 0).toLocaleString(undefined, {maximumFractionDigits: 1});
    const day = s => (s || '').slice(0, 10);
    function when(s) {
      if (!s || s.slice(0, 4) === '0001') return '';
      const d = new Date(s);
      return isNaN(d.getTime()) ? '' : d.toLocaleString();
    }
    function shortDay(s) {
      const d = new Date(day(s) + 'T00:00:00Z');
      return isNaN(d.getTime()) ? day(s) : d.toLocaleDateString(undefined, {month: 'short', day: 'numeric', timeZone: 'UTC'});
    }
    const isoDay = d => d.toISOString().slice(0, 10);
    // safeURL keeps only an https (or, for a test hub, http) link: an invoice's
    // page is the billing system's, never a script.
    function safeURL(u) {
      try {
        const x = new URL(u);
        return x.protocol === 'https:' || x.protocol === 'http:' ? x.href : '';
      } catch (_) {
        return '';
      }
    }
    const ok = d => { if (!d || d.error) throw new Error((d && (d.error.message || d.error)) || 'no answer'); return d; };
    const errText = e => (e && (e.message || e.error)) || String(e || 'failed');

    // ── where the tab is ────────────────────────────────────────────────────

    function root() { return el('billRoot'); }

    // The chart's tooltip follows the pointer and the keyboard focus.
    let tipsWired = false;
    function wireTips() {
      const box = el('tab-billing');
      if (tipsWired || !box) return;
      tipsWired = true;
      box.addEventListener('pointermove', tip);
      box.addEventListener('focusin', tip);
      box.addEventListener('pointerleave', untip, true);
      box.addEventListener('focusout', untip);
    }

    function open() {
      wireTips();
      st.face = h.billing();
      st.withdrawn = false;
      // Opened by its address before /api/me has answered: perms() opens it
      // again once it has.
      st.waiting = !h.known();
      if (st.waiting) {
        draw('<p class="deferred-note">Loading…</p>');
        return Promise.resolve();
      }
      if (!st.face) {
        draw('<p class="deferred-note">Billing is shown to the hub&#39;s administrators and to a customer&#39;s ' +
          'administrators.</p>');
        return Promise.resolve();
      }
      if (st.face === 'hub') {
        const seq = ++st.seq, pushes = st.pushes;
        return api('/api/billing/overview').then(ok).then(d => {
          if (seq !== st.seq) return;
          if (pushes === st.pushes || !st.overview) st.overview = d;
          st.cur ? showCustomer(st.cur) : drawOverview();
        }).catch(e => { if (seq === st.seq) draw(failNote('the customers&#39; spend', e)); });
      }
      const seq = ++st.seq;
      return api('/api/customers').then(ok).then(d => {
        if (seq !== st.seq) return;
        st.mine = (d.customers || []).filter(c => c.my_role === 'customer.admin' && c.status === 'active');
        if (!st.mine.some(c => c.id === st.cur)) st.cur = st.mine.length ? st.mine[0].id : '';
        if (!st.cur) { draw('<p class="deferred-note">You administer no active customer.</p>'); return; }
        showCustomer(st.cur);
      }).catch(e => { if (seq === st.seq) draw(failNote('your customers', e)); });
    }

    // perms is told /api/me answered while the tab is on screen: the face it
    // shows may have changed, or it was waiting for the answer.
    function perms() {
      if (st.waiting || h.billing() !== st.face) {
        st.cur = '';
        return open();
      }
    }

    function failNote(what, e) {
      return '<p class="deferred-note" role="alert">Could not read ' + what + ': ' + esc(errText(e)) +
        ' <button class="btn" data-act="open">Retry</button></p>';
    }

    function draw(html) {
      const r = root();
      if (r) r.innerHTML = html;
    }

    // ── the Customers view (hub administrators) ─────────────────────────────

    function drawOverview() {
      const ov = st.overview;
      if (!ov) return;
      st.cur = '';
      const list = ov.customers || [];
      let tot = {model: 0, runtime: 0, est: 0, billed: 0};
      list.forEach(c => {
        const s = c.spend || {};
        tot.model += s.model_usd || 0; tot.runtime += s.runtime_usd || 0;
        tot.est += s.cloud_estimated_usd || 0; tot.billed += (s.cloud_actual_usd || 0) + (s.cloud_markup_usd || 0);
      });
      const un = ov.unattributed || {billed: []};
      let html = '<div class="section-title bill-head"><span>Customers</span>' +
        '<span class="bill-sub">' + esc(ov.period || '') + ', month to date (UTC)</span>' +
        '<button class="btn primary bill-new" data-act="newCustomer" title="Make a customer, bill it, give it a budget and a pool of its own">+ New customer</button></div>';
      html += tiles([
        ['Customers', String(list.length), ''],
        ['Models', usd(tot.model), 'all customers'],
        ['Executor time', usd(tot.runtime), 'with storage and egress'],
        ['Cloud, estimated', usd(tot.est), 'days the cloud has not billed'],
        ['Cloud, billed', usd(tot.billed), 'markup included'],
        ['Unattributed cloud cost', moneys(un.billed), 'billed to no customer'],
      ]);
      if (!list.length) {
        html += '<p class="deferred-note">No customers yet. <strong>+ New customer</strong> makes one, bills it ' +
          'through Stripe or PayPal, gives it a budget and an executor pool of its own.</p>';
      } else {
        html += '<div class="table-scroll"><table class="bill-table bill-wide"><thead><tr><th>Customer</th><th>Spend</th>' +
          '<th>Models</th><th>Executor time</th><th>Cloud est.</th><th>Cloud billed</th><th>Budget</th>' +
          '<th>Billed through</th><th>Nodes</th></tr></thead><tbody>' +
          list.map(rowOf).join('') + '</tbody></table></div>';
      }
      if (ov.provider) {
        const p = ov.provider;
        html += '<p class="bill-note">The hub&#39;s own projects and pools: ' + usd(p.total_usd) + ' (models ' +
          usd(p.model_usd) + ', executor time ' + usd(p.runtime_usd) + ', cloud ' +
          usd((p.cloud_estimated_usd || 0) + (p.cloud_actual_usd || 0)) + ').</p>';
      }
      html += unattributed(un);
      html += syncs(ov.cloud_syncs || []);
      if ((ov.problems || []).length) {
        html += '<p class="bill-note" role="alert">Not read: ' + ov.problems.map(esc).join('; ') + '</p>';
      }
      draw(html);
    }

    function rowOf(c, i) {
      const s = c.spend || {}, cu = c.customer || {};
      const nodes = (c.pools || []).reduce((n, p) => n + (p.nodes || 0), 0);
      const pools = (c.pools || []).length;
      return '<tr><td><button class="bill-link" data-act="pick" data-arg="' + esc(cu.id) + '">' + esc(cu.name || cu.slug) +
        '</button><div class="bill-sub">' + esc(cu.slug) + (cu.status !== 'active' ? ' · ' + esc(cu.status) : '') +
        (c.markup_percent ? ' · ' + num(c.markup_percent) + '% markup' : '') + '</div></td>' +
        '<td class="bill-num"><strong>' + usd(s.total_usd) + '</strong>' + splitBar(s) + '</td>' +
        '<td class="bill-num">' + usd(s.model_usd) + '</td><td class="bill-num">' + usd(s.runtime_usd) + '</td>' +
        '<td class="bill-num">' + usd(s.cloud_estimated_usd) + '</td>' +
        '<td class="bill-num">' + moneys((s.cloud_actual || []).concat(s.cloud_markup || [])) + '</td>' +
        '<td>' + budgetCell(c.budget) + '</td><td>' + standing(c) + '</td>' +
        '<td>' + (pools ? nodes + ' live in ' + pools + ' pool' + (pools === 1 ? '' : 's') : '<span class="bill-sub">no pool</span>') +
        '</td></tr>';
    }

    // splitBar is the month's spend split as a thin segmented bar: models,
    // executor time, cloud estimated, cloud billed. It carries no numbers; the
    // row's cells do.
    function splitBar(s) {
      const parts = [s.model_usd || 0, s.runtime_usd || 0, s.cloud_estimated_usd || 0,
        (s.cloud_actual_usd || 0) + (s.cloud_markup_usd || 0)].map(v => Math.max(0, v));
      const sum = parts.reduce((a, b) => a + b, 0);
      if (!(sum > 0)) return '';
      return '<div class="bill-split" aria-hidden="true">' + parts.map((v, i) => v > 0
        ? '<span style="flex:' + (v / sum).toFixed(4) + ';background:var(--s' + (i + 1) + ')"></span>' : '').join('') + '</div>';
    }

    // The tightest cap's use: what decides whether the customer is held.
    function budgetCell(b) {
      if (!b) return '';
      const caps = b.caps || [];
      let worst = null;
      caps.forEach(c => { if (!worst || c.percent > worst.percent) worst = c; });
      const hold = b.hold ? '<div class="bill-hold">held: ' + esc(b.hold.code || '') + '</div>' : '';
      if (!worst) return '<span class="bill-sub">no budget</span>' + hold;
      const pct = Math.max(0, worst.percent || 0);
      const level = pct >= 100 ? 'var(--red)' : pct >= 80 ? 'var(--yellow)' : 'var(--accent)';
      return '<div class="bill-meter" role="img" aria-label="' + esc(Math.round(pct) + '% of the ' + worst.scope + ' cap') + '">' +
        '<span style="width:' + Math.min(100, pct).toFixed(1) + '%;background:' + level + '"></span></div>' +
        '<div class="bill-sub">' + Math.round(pct) + '% of ' + esc(worst.scope) + ' ' + money(worst.cap, b.currency) + '</div>' + hold;
    }

    function standing(c) {
      const a = c.account, b = (c.budget && c.budget.billing) || {};
      const prov = a ? ({stripe: 'Stripe', paypal: 'PayPal'}[a.provider] || esc(a.provider)) : '';
      const status = b.status && b.status !== 'active' ? '<div class="bill-hold">' + esc(b.status) + '</div>' : '';
      if (!a) return '<span class="bill-sub">not billed through a billing system</span>' + status;
      return prov + '<div class="bill-sub">' + (a.linked ? esc(a.status || 'linked') : esc(a.state || 'linking')) + '</div>' + status;
    }

    function unattributed(un) {
      if (!un || !(un.billed || []).length) return '';
      let html = '<h3 class="bill-h3">Cloud cost no customer could be given</h3>' +
        '<p class="bill-note">What the cloud billed this month for resources neither this hub&#39;s record of the ' +
        'pools&#39; nodes nor their tags tie to a customer: ' + moneys(un.billed) + '.</p>';
      if ((un.by_reason || []).length) {
        html += '<ul class="bill-list">' + un.by_reason.map(r => '<li>' + esc(r.reason) + ': ' + moneys(r.billed) +
          ' (' + r.lines + ' line' + (r.lines === 1 ? '' : 's') + ')</li>').join('') + '</ul>';
      }
      if ((un.lines || []).length) {
        html += '<div class="table-scroll"><table class="bill-table"><thead><tr><th>Day</th><th>Azure resource</th>' +
          '<th>Why</th><th>Cost</th></tr></thead><tbody>' + un.lines.map(l => '<tr><td>' + esc(day(l.day)) + '</td>' +
          '<td class="bill-ref">' + esc(l.resource_id) + '</td><td>' + esc(l.reason) + '</td><td class="bill-num">' +
          money(l.cost, l.currency) + '</td></tr>').join('') + '</tbody></table></div>';
        if (un.more_lines) html += '<p class="bill-note">' + un.more_lines + ' smaller lines are not listed.</p>';
      }
      return html;
    }

    function syncs(list) {
      if (!list.length) return '<p class="bill-note">No sync of the cloud&#39;s billing is on record here.</p>';
      return '<p class="bill-note">' + list.map(s => 'Cloud billing ' + esc(s.scope) + ': ' +
        (s.last_success_at ? 'synced ' + esc(when(s.last_success_at)) : 'never synced') +
        (s.last_error ? ' — last attempt failed: ' + esc(s.last_error) : '')).join('<br>') + '</p>';
    }

    function tiles(list) {
      return '<div class="bill-tiles">' + list.map(([label, value, sub]) => '<div class="bill-tile"><div class="bill-tile-label">' +
        esc(label) + '</div><div class="bill-tile-value">' + value + '</div>' + (sub ? '<div class="bill-sub">' + esc(sub) + '</div>' : '') +
        '</div>').join('') + '</div>';
    }

    // ── one customer's Billing view ─────────────────────────────────────────

    function pick(id) {
      if (!id) return;
      st.cur = id;
      st.usage = null;
      showCustomer(id);
    }

    function back() {
      st.cur = '';
      st.usage = st.summary = st.invoices = null;
      if (st.overview) drawOverview();
      open();
    }

    function pickMine() {
      pick(this && this.value);
    }

    function showCustomer(id) {
      const seq = ++st.seq, pushes = st.pushes;
      if (!st.pushed || st.pushed.id !== id) st.pushed = null;
      const base = '/api/customers/' + encodeURIComponent(id) + '/billing';
      const fromOverview = st.overview && (st.overview.customers || []).find(c => c.customer.id === id);
      if (fromOverview) {
        st.summary = Object.assign({}, fromOverview, {period: st.overview.period, hub_currency: st.overview.hub_currency});
        drawCustomer();
      } else {
        draw('<p class="deferred-note">Loading…</p>');
      }
      return api(base + '/summary').then(ok).then(d => {
        if (seq !== st.seq) return;
        st.summary = pushes !== st.pushes && st.pushed && st.pushed.id === id ? Object.assign({}, d, st.pushed.sum) : d;
        drawCustomer();
        loadUsage();
        loadInvoices(true);
      }).catch(e => { if (seq === st.seq) draw(failNote('the customer&#39;s billing', e)); });
    }

    // The period's first and last days, in UTC as the hub counts them.
    function period() {
      const now = new Date();
      const today = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
      const back = n => new Date(today.getTime() - n * 86400000);
      switch (st.preset) {
        case 'last': {
          const first = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth() - 1, 1));
          const last = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), 0));
          return [isoDay(first), isoDay(last)];
        }
        case '30': return [isoDay(back(29)), isoDay(today)];
        case '90': return [isoDay(back(89)), isoDay(today)];
        case 'custom': return [st.from || isoDay(today), st.to || isoDay(today)];
        default: return [isoDay(new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), 1))), isoDay(today)];
      }
    }

    function reachesToday() {
      const today = new Date().toISOString().slice(0, 10);
      return period()[1] >= today;
    }

    function loadUsage() {
      if (!st.cur) return Promise.resolve();
      const seq = ++st.usageSeq;
      const [from, to] = period();
      const box = el('billUsage');
      if (box) box.classList.add('bill-stale');
      return api('/api/customers/' + encodeURIComponent(st.cur) + '/billing/usage?from=' + from + '&to=' + to).then(ok).then(d => {
        if (seq !== st.usageSeq) return;
        st.usage = d;
        drawUsage();
      }).catch(e => {
        if (seq !== st.usageSeq) return;
        const b = el('billUsage');
        if (b) { b.classList.remove('bill-stale'); b.innerHTML = '<p class="bill-note" role="alert">Could not read the usage: ' + esc(errText(e)) + '</p>'; }
      });
    }

    function loadInvoices(force) {
      const id = st.cur;
      if (!id || (!force && st.invoicesFor === id)) return;
      st.invoicesFor = id;
      const box = el('billInvoices');
      if (!st.summary || !st.summary.account) {
        st.invoices = [];
        if (box) box.innerHTML = '<p class="bill-note">Not billed through a billing system, so there are no invoices here.</p>';
        return;
      }
      if (box) box.innerHTML = '<p class="bill-note">Asking the billing system…</p>';
      api('/api/customers/' + encodeURIComponent(id) + '/billing/invoices').then(ok).then(d => {
        if (st.cur !== id) return;
        st.invoices = d.invoices || [];
        drawInvoices();
      }).catch(e => {
        if (st.cur !== id) return;
        const b = el('billInvoices');
        if (b) b.innerHTML = '<p class="bill-note" role="alert">The billing system did not answer: ' + esc(errText(e)) + '</p>';
      });
    }

    function drawCustomer() {
      const sum = st.summary;
      if (!sum) return;
      const cu = sum.customer || {};
      const hub = st.face === 'hub';
      let html = '<div class="section-title bill-head">';
      if (hub) html += '<button class="btn" data-act="back" title="Every customer">&larr; Customers</button>';
      html += '<span class="bill-name">' + esc(cu.name || cu.slug) + '</span><span class="badge ' + (cu.status === 'active' ? 'running' : 'paused') +
        '">' + esc(cu.status || '') + '</span>';
      if (hub) {
        html += '<span class="bill-actions"><button class="btn" data-act="edit">Edit billing…</button>' +
          '<button class="btn" data-act="addPool">+ Pool</button></span>';
      }
      html += '</div>';
      if (!hub && st.mine.length > 1) {
        html += '<div class="form-row" style="max-width:360px"><label class="form-label" for="billMine">Customer</label>' +
          '<select class="form-input form-select" id="billMine" data-change="pickMine">' + st.mine.map(c => '<option value="' +
          esc(c.id) + '"' + (c.id === st.cur ? ' selected' : '') + '>' + esc(c.name || c.slug) + '</option>').join('') + '</select></div>';
      }
      html += '<div id="billSummary">' + summaryHTML(sum) + '</div>';
      const [from, to] = period();
      html += '<div class="bill-filters" role="group" aria-label="Period">' +
        [['mtd', 'This month'], ['last', 'Last month'], ['30', 'Last 30 days'], ['90', 'Last 90 days'], ['custom', 'From…']].map(([k, l]) =>
          '<button class="btn' + (st.preset === k ? ' primary' : '') + '" aria-pressed="' + (st.preset === k) + '" data-act="setPeriod" data-arg="' +
          k + '">' + l + '</button>').join('') +
        (st.preset === 'custom' ? '<input class="form-input bill-date" type="date" id="billFrom" aria-label="First day" value="' + esc(from) +
          '" data-change="setCustom"><input class="form-input bill-date" type="date" id="billTo" aria-label="Last day" value="' + esc(to) +
          '" data-change="setCustom">' : '') +
        '<span class="bill-actions"><button class="btn" data-act="exportCSV" title="Every day’s ledger totals by project, executor and kind">Export CSV</button>' +
        '<button class="btn" data-act="exportJSON">Export JSON</button></span></div>';
      html += '<div id="billUsage" class="bill-stale">' + (st.usage ? '' : '<p class="bill-note">Reading the period…</p>') + '</div>';
      html += '<h3 class="bill-h3">Invoices</h3><div id="billInvoices"></div>';
      draw(html);
      if (st.usage) drawUsage();
      if (st.invoices && st.invoicesFor === st.cur) drawInvoices();
    }

    // summaryHTML is the month so far: what a push redraws, in place, leaving
    // the period's controls and figures below it alone.
    function summaryHTML(sum) {
      const s = sum.spend || {};
      return '<p class="bill-sub">' + esc(sum.period || '') + ', month to date (UTC). ' + standingLine(sum) + '</p>' +
        tiles([
          ['This month', '<strong>' + usd(s.total_usd) + '</strong>', ''],
          ['Models', usd(s.model_usd), num(s.model_tokens) + ' tokens'],
          ['Executor time', usd(s.runtime_usd), 'with storage and egress'],
          ['Cloud, estimated', usd(s.cloud_estimated_usd), num(s.node_hours) + ' node-hours'],
          ['Cloud, billed', moneys(s.cloud_actual), (s.cloud_markup || []).length ? 'plus ' + moneys(s.cloud_markup) + ' markup' : 'by the cloud'],
        ]) +
        '<h3 class="bill-h3">Budget and alerts</h3>' + budgetBlock(sum.budget || {}, sum.alerts || []) + poolsBlock(sum.pools || []);
    }

    function drawSummary() {
      const box = el('billSummary');
      if (box && st.summary) box.innerHTML = summaryHTML(st.summary);
      else drawCustomer();
    }

    function standingLine(sum) {
      const a = sum.account, b = (sum.budget && sum.budget.billing) || {};
      const status = b.status && b.status !== 'active' ? ' Billing status: <strong>' + esc(b.status) + '</strong>.' : '';
      const markup = sum.markup_percent ? ' A ' + num(sum.markup_percent) + '% markup is charged on its cloud cost.' : '';
      if (!a) return 'Not billed through a billing system.' + status + markup;
      const prov = {stripe: 'Stripe', paypal: 'PayPal'}[a.provider] || a.provider;
      return 'Billed through ' + esc(prov) + (a.linked ? ' (' + esc(a.status || 'linked') + ')' : ' (' + esc(a.state || 'linking') + ')') +
        '.' + status + markup;
    }

    function budgetBlock(b, alerts) {
      let html = '';
      if (b.hold) html += '<p class="bill-hold" role="status">Its runs are held: ' + esc(b.hold.detail || b.hold.code || '') + '</p>';
      if (b.problem) html += '<p class="bill-hold" role="alert">' + esc(b.problem) + '</p>';
      const caps = b.caps || [];
      if (!caps.length) {
        html += '<p class="bill-note">No budget: nothing stops its runs for what they cost.</p>';
      } else {
        html += '<div class="bill-caps">' + caps.map(c => {
          const pct = Math.max(0, c.percent || 0);
          const level = pct >= 100 ? 'var(--red)' : pct >= 80 ? 'var(--yellow)' : 'var(--accent)';
          return '<div class="bill-cap"><div class="bill-cap-head"><span>' + esc(c.scope) + (c.source === 'internal' ? ' (its own cap)' : '') +
            '</span><span>' + money(c.spent, b.currency) + ' of ' + money(c.cap, b.currency) + '</span></div>' +
            '<div class="bill-meter" role="img" aria-label="' + esc(Math.round(pct) + '% of the ' + c.scope + ' cap') + '"><span style="width:' +
            Math.min(100, pct).toFixed(1) + '%;background:' + level + '"></span></div><div class="bill-sub">' + Math.round(pct) + '%' +
            (c.stops ? ', stops its runs when reached' : ', alerts only') + '</div></div>';
        }).join('') + '</div>';
      }
      if (b.credit) {
        html += '<p class="bill-note">Prepaid credit: ' + money(b.credit.remaining, b.currency) + ' left of ' + money(b.credit.granted, b.currency) + '.</p>';
      }
      if (alerts.length) {
        const whose = a => a.source === 'internal' ? ' (its own cap)' : a.source === 'credit' ? ' (its credit)' : '';
        html += '<ul class="bill-list">' + alerts.map(a => '<li>' + esc(a.threshold + '% of the ' + a.scope + ' cap' + whose(a)) +
          ' — ' + money(a.spent, a.currency) + ' of ' + money(a.cap, a.currency) +
          (a.alerted_at ? ', alerted ' + esc(when(a.alerted_at)) : ', alert pending') + '</li>').join('') + '</ul>';
      } else if (caps.length) {
        html += '<p class="bill-note">No alert threshold crossed this month.</p>';
      }
      return html;
    }

    function poolsBlock(pools) {
      if (!pools.length) return '';
      return '<h3 class="bill-h3">Dedicated pools</h3><div class="bill-tiles">' + pools.map(p => '<div class="bill-tile">' +
        '<div class="bill-tile-label">' + esc(p.name) + (p.cordoned ? ' · cordoned' : '') + '</div><div class="bill-tile-value">' +
        (p.nodes || 0) + ' node' + (p.nodes === 1 ? '' : 's') + ' up</div><div class="bill-sub">' + (p.ready || 0) + ' ready' +
        ((p.vm_sizes || []).length ? ' · ' + esc(p.vm_sizes.join(', ')) : '') + ((p.regions || []).length ? ' · ' + esc(p.regions.join(', ')) : '') +
        (p.provisioner ? ' · ' + esc(p.provisioner) : '') + '</div></div>').join('') + '</div>';
    }

    // ── the period's usage ──────────────────────────────────────────────────

    function setPeriod(k) {
      st.preset = k;
      if (k === 'custom' && !st.from) [st.from, st.to] = [period()[0], period()[1]];
      drawCustomer();
      if (k !== 'custom') loadUsage();
    }

    function setCustom() {
      const f = (el('billFrom') || {}).value, t = (el('billTo') || {}).value;
      if (!f || !t) return;
      st.from = f; st.to = t;
      loadUsage();
    }

    function setBy(k) {
      st.by = k;
      drawUsage();
    }

    // The series the chart splits by: the four kinds of spend, or the
    // projects or pools that spent most — seven at most, the rest as Other.
    function seriesOf(u) {
      if (st.by === 'kind') {
        return [
          {key: 'model', name: 'Models', val: d => d.spend.model_usd},
          {key: 'runtime', name: 'Executor time', val: d => d.spend.runtime_usd},
          {key: 'est', name: 'Cloud, estimated', val: d => d.spend.cloud_estimated_usd},
          {key: 'billed', name: 'Cloud, billed', val: d => (d.spend.cloud_actual_usd || 0) + (d.spend.cloud_markup_usd || 0)},
        ];
      }
      const slices = st.by === 'project' ? u.projects : u.pools;
      const field = st.by === 'project' ? 'projects' : 'pools';
      const top = slices.filter(x => x.spend.total_usd > 0).slice(0, 7);
      const named = new Set(top.map(x => x.key));
      const out = top.map(x => ({key: x.key, name: x.name, val: d => (d[field] || {})[x.key] || 0}));
      if (slices.some(x => !named.has(x.key) && x.spend.total_usd !== 0)) {
        out.push({key: '\u0000other', name: 'Other', other: true, val: d => Object.keys(d[field] || {}).filter(k => !named.has(k))
          .reduce((a, k) => a + d[field][k], 0)});
      }
      return out;
    }

    function drawUsage() {
      const box = el('billUsage');
      const u = st.usage;
      if (!box || !u) return;
      box.classList.remove('bill-stale');
      const t = u.totals || {};
      let html = '<p class="bill-sub">' + esc(day(u.from)) + ' to ' + esc(day(new Date(new Date(u.to).getTime() - 86400000).toISOString())) +
        ': <strong>' + usd(t.total_usd) + '</strong> — models ' + usd(t.model_usd) + ', executor time ' + usd(t.runtime_usd) +
        ', cloud estimated ' + usd(t.cloud_estimated_usd) + ', cloud billed ' + moneys((t.cloud_actual || []).concat(t.cloud_markup || [])) + '.</p>';
      html += '<div class="bill-chart-head"><h3 class="bill-h3">Spend per day</h3><div class="bill-seg" role="group" aria-label="Split by">' +
        [['kind', 'Kind'], ['project', 'Project'], ['pool', 'Pool']].map(([k, l]) => '<button class="btn' + (st.by === k ? ' primary' : '') +
          '" aria-pressed="' + (st.by === k) + '" data-act="setBy" data-arg="' + k + '">' + l + '</button>').join('') + '</div></div>';
      const series = seriesOf(u);
      html += chart(u.days || [], series);
      html += sliceTable('By project', u.projects || [], 'Project');
      html += sliceTable('By pool', u.pools || [], 'Pool');
      html += nodesTable(u);
      html += billedTable(u);
      box.innerHTML = html;
    }

    // chart draws stacked columns, one per day: 24px at most, a 2px gap of
    // the surface between parts, the top end rounded. Each column is a
    // keyboard stop whose tooltip lists every series that day; the legend
    // names the series, and the table under it holds every figure.
    function chart(days, series) {
      if (!days.length) return '<p class="bill-note">No days in the period yet.</p>';
      const totals = days.map(d => series.reduce((a, s) => a + Math.max(0, s.val(d) || 0), 0));
      const max = Math.max(...totals, 0);
      const step = niceStep(max / 4 || 1);
      const top = Math.max(step, Math.ceil(max / step) * step);
      // As wide as the box it is drawn in, a quarter's days included: a
      // column's slot shrinks to 2px before the chart would scroll.
      const H = 180, pad = 4, left = 52, bottom = 22;
      const box = el('billUsage');
      const avail = Math.max(240, (box && box.clientWidth) || 720);
      const slot = Math.max(2, Math.min(36, Math.floor((avail - left - pad) / days.length)));
      const barW = Math.max(1, Math.min(24, Math.round(slot * 0.62)));
      const W = left + days.length * slot + pad;
      const y = v => H - bottom - (v / top) * (H - bottom - pad);
      let svg = '<svg class="bill-svg" width="' + W + '" height="' + H + '" viewBox="0 0 ' + W + ' ' + H + '" role="group" aria-label="Spend per day">';
      for (let v = 0; v <= top + 1e-9; v += step) {
        const yy = Math.round(y(v)) + 0.5;
        svg += '<line x1="' + left + '" x2="' + (W - pad) + '" y1="' + yy + '" y2="' + yy + '" class="bill-grid"/>' +
          '<text x="' + (left - 6) + '" y="' + (yy + 4) + '" text-anchor="end" class="bill-axis">' + esc(axisMoney(v)) + '</text>';
      }
      const labelEvery = Math.ceil(days.length / Math.max(1, Math.floor((W - left) / 56)));
      days.forEach((d, i) => {
        const x = left + i * slot + (slot - barW) / 2;
        let base = H - bottom;
        let parts = '';
        const vals = series.map(s => Math.max(0, s.val(d) || 0));
        const lastIdx = vals.reduce((li, v, j) => v > 0 ? j : li, -1);
        vals.forEach((v, j) => {
          if (!(v > 0)) return;
          const hgt = Math.max(1, (v / top) * (H - bottom - pad));
          const yTop = base - hgt;
          const fill = series[j].other ? 'var(--s8)' : 'var(--s' + (j + 1) + ')';
          // A 2px gap of the surface under every part but the lowest.
          const drawH = Math.max(1, hgt - (j > 0 ? 2 : 0));
          parts += j === lastIdx ? roundTop(x, yTop, barW, drawH, fill) :
            '<rect x="' + x.toFixed(1) + '" y="' + yTop.toFixed(1) + '" width="' + barW + '" height="' + drawH.toFixed(1) + '" fill="' + fill + '"/>';
          base = yTop;
        });
        const label = shortDay(d.day) + ': ' + usdText(totals[i]) + (totals[i] > 0 ? ' — ' + series.map((s, j) => vals[j] > 0 ? s.name + ' ' + usdText(vals[j]) : '')
          .filter(Boolean).join(', ') : '');
        svg += '<g class="bill-col" role="img" tabindex="0" data-i="' + i + '" aria-label="' + esc(label) + '">' +
          '<rect x="' + (left + i * slot) + '" y="0" width="' + slot + '" height="' + (H - bottom) + '" fill="transparent"/>' + parts + '</g>';
        if (i % labelEvery === 0) {
          svg += '<text x="' + (left + i * slot + slot / 2) + '" y="' + (H - 6) + '" text-anchor="middle" class="bill-axis">' + esc(shortDay(d.day)) + '</text>';
        }
      });
      svg += '<line x1="' + left + '" x2="' + (W - pad) + '" y1="' + (H - bottom + 0.5) + '" y2="' + (H - bottom + 0.5) + '" class="bill-base"/></svg>';
      const legend = series.length > 1 ? '<ul class="bill-legend">' + series.map((s, j) => '<li><span class="bill-key" style="background:' +
        (s.other ? 'var(--s8)' : 'var(--s' + (j + 1) + ')') + '"></span>' + esc(s.name) + '</li>').join('') + '</ul>' : '';
      const table = '<details class="bill-details"><summary>The figures, day by day</summary><div class="table-scroll"><table class="bill-table">' +
        '<thead><tr><th>Day</th>' + series.map(s => '<th>' + esc(s.name) + '</th>').join('') + '<th>Total</th></tr></thead><tbody>' +
        days.map((d, i) => '<tr><td>' + esc(day(d.day)) + '</td>' + series.map(s => '<td class="bill-num">' + usd(s.val(d) || 0) + '</td>').join('') +
          '<td class="bill-num">' + usd(totals[i]) + '</td></tr>').join('') + '</tbody></table></div></details>';
      return legend + '<div class="bill-chart" data-series="' + esc(String(series.length)) + '">' + svg +
        '<div class="bill-tip" role="tooltip" hidden></div></div>' + table;
    }

    function roundTop(x, y, w, hgt, fill) {
      const r = Math.min(4, w / 2, hgt);
      return '<path d="M' + x.toFixed(1) + ' ' + (y + hgt).toFixed(1) + 'V' + (y + r).toFixed(1) + 'Q' + x.toFixed(1) + ' ' + y.toFixed(1) + ' ' +
        (x + r).toFixed(1) + ' ' + y.toFixed(1) + 'H' + (x + w - r).toFixed(1) + 'Q' + (x + w).toFixed(1) + ' ' + y.toFixed(1) + ' ' +
        (x + w).toFixed(1) + ' ' + (y + r).toFixed(1) + 'V' + (y + hgt).toFixed(1) + 'Z" fill="' + fill + '"/>';
    }

    function niceStep(raw) {
      const p = Math.pow(10, Math.floor(Math.log10(raw)));
      const n = raw / p;
      return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
    }

    function axisMoney(v) {
      if (v >= 1e6) return '$' + (v / 1e6).toFixed(v % 1e6 ? 1 : 0) + 'M';
      if (v >= 1e4) return '$' + (v / 1e3).toFixed(v % 1e3 ? 1 : 0) + 'K';
      return '$' + (v >= 10 || v === 0 ? v.toFixed(0) : v.toFixed(2));
    }

    // tip shows a column's figures where the pointer or the focus is.
    function tip(e) {
      const col = e.target.closest && e.target.closest('.bill-col');
      const chartEl = e.target.closest && e.target.closest('.bill-chart');
      if (!chartEl) return;
      const t = chartEl.querySelector('.bill-tip');
      if (!col) { if (t) t.hidden = true; return; }
      const r = col.getBoundingClientRect(), box = chartEl.getBoundingClientRect();
      t.textContent = col.getAttribute('aria-label');
      t.hidden = false;
      const x = r.left - box.left + chartEl.scrollLeft + r.width / 2;
      t.style.left = Math.max(4, Math.min(x - 110, chartEl.scrollWidth - 224)) + 'px';
      t.style.top = '4px';
    }
    function untip(e) {
      const chartEl = e.target.closest && e.target.closest('.bill-chart');
      const t = chartEl && chartEl.querySelector('.bill-tip');
      if (t && !(e.relatedTarget && chartEl.contains(e.relatedTarget))) t.hidden = true;
    }

    function sliceTable(title, list, what) {
      if (!list.length) return '';
      return '<h3 class="bill-h3">' + esc(title) + '</h3><div class="table-scroll"><table class="bill-table"><thead><tr><th>' + esc(what) +
        '</th><th>Total</th><th>Models</th><th>Executor time</th><th>Cloud est.</th><th>Cloud billed</th></tr></thead><tbody>' +
        list.map(x => '<tr><td>' + esc(x.name) + (x.key && x.key !== 'other' && what === 'Project' ? '<div class="bill-sub bill-ref">' + esc(x.key) + '</div>' : '') +
          '</td><td class="bill-num"><strong>' + usd(x.spend.total_usd) + '</strong></td><td class="bill-num">' + usd(x.spend.model_usd) + '</td>' +
          '<td class="bill-num">' + usd(x.spend.runtime_usd) + '</td><td class="bill-num">' + usd(x.spend.cloud_estimated_usd) + '</td>' +
          '<td class="bill-num">' + moneys((x.spend.cloud_actual || []).concat(x.spend.cloud_markup || [])) + '</td></tr>').join('') +
        '</tbody></table></div>';
    }

    function nodesTable(u) {
      const nodes = u.nodes || [];
      if (!nodes.length) return '<h3 class="bill-h3">Dedicated nodes</h3><p class="bill-note">No node of its own in the period.</p>';
      return '<h3 class="bill-h3">Dedicated nodes</h3><div class="table-scroll"><table class="bill-table bill-wide"><thead><tr><th>Node</th><th>Pool</th>' +
        '<th>Size and place</th><th>Azure resource</th><th>Up</th><th>Hours</th><th>Estimated</th></tr></thead><tbody>' +
        nodes.map(n => '<tr><td>' + esc(n.node_name || n.node_uid) + (n.live ? ' <span class="badge running">up</span>' : '') + '</td>' +
          '<td>' + esc(n.pool_name || n.pool_id) + '</td><td>' + esc([n.vm_size, n.region, n.zone && 'zone ' + n.zone].filter(Boolean).join(', ')) +
          (n.node_pool ? '<div class="bill-sub">node pool ' + esc(n.node_pool) + '</div>' : '') + '</td>' +
          '<td class="bill-ref">' + esc(n.resource_id || '') + '</td><td>' + esc(when(n.created_at)) + (n.deleted_at && n.deleted_at.slice(0, 4) !== '0001'
          ? '<div class="bill-sub">to ' + esc(when(n.deleted_at)) + '</div>' : '') + '</td><td class="bill-num">' + num(n.hours) + '</td>' +
          '<td class="bill-num">' + usd(n.estimated_usd) + (n.replaced_usd ? '<div class="bill-sub">' + usd(n.replaced_usd) + ' since billed</div>' : '') +
          (n.unpriced ? '<div class="bill-sub">no public price</div>' : '') + '</td></tr>').join('') + '</tbody></table></div>' +
        (u.more_nodes ? '<p class="bill-note">' + u.more_nodes + ' more nodes cost less and are in the export.</p>' : '');
    }

    function billedTable(u) {
      const lines = u.billed || [];
      if (!lines.length) return '';
      return '<h3 class="bill-h3">Billed by the cloud</h3><div class="table-scroll"><table class="bill-table"><thead><tr><th>Azure resource</th>' +
        '<th>Pool</th><th>Days</th><th>Cost</th></tr></thead><tbody>' + lines.map(l => '<tr><td class="bill-ref">' + esc(l.resource_id) +
        '</td><td>' + esc(l.pool_name || l.pool_id || '') + '</td><td>' + l.days + ' (' + esc(day(l.first)) + ' to ' + esc(day(l.last)) + ')</td>' +
        '<td class="bill-num">' + money(l.cost, l.currency) + (l.currency !== 'USD' && l.usd_known ? '<div class="bill-sub">' + usd(l.cost_usd) +
          '</div>' : '') + '</td></tr>').join('') + '</tbody></table></div>' +
        (u.more_billed ? '<p class="bill-note">' + u.more_billed + ' smaller resources are in the export.</p>' : '');
    }

    function drawInvoices() {
      const box = el('billInvoices');
      if (!box) return;
      const list = st.invoices || [];
      if (!list.length) { box.innerHTML = '<p class="bill-note">No invoices yet.</p>'; return; }
      box.innerHTML = '<div class="table-scroll"><table class="bill-table"><thead><tr><th>Invoice</th><th>Status</th><th>Period</th>' +
        '<th>Total</th><th>Due</th><th></th></tr></thead><tbody>' + list.map(inv => {
          const cents = v => (Number(v) || 0) / 100;
          const page = safeURL(inv.hosted_url), pdf = safeURL(inv.pdf_url);
          return '<tr><td>' + esc(inv.number || inv.id) + '</td><td>' + esc(inv.status) + '</td><td>' +
            esc(inv.period_start ? day(inv.period_start) + ' to ' + day(inv.period_end) : day(inv.created)) + '</td>' +
            '<td class="bill-num">' + money(cents(inv.total), inv.currency) + (inv.amount_remaining ? '<div class="bill-sub">' +
              money(cents(inv.amount_remaining), inv.currency) + ' open</div>' : '') + '</td><td>' + esc(day(inv.due_date)) + '</td><td>' +
            (page ? '<a href="' + esc(page) + '" target="_blank" rel="noopener noreferrer">Open</a>' : '') +
            (pdf ? ' <a href="' + esc(pdf) + '" target="_blank" rel="noopener noreferrer">PDF</a>' : '') + '</td></tr>';
        }).join('') + '</tbody></table></div>';
    }

    // ── export ──────────────────────────────────────────────────────────────

    function exportAs(format) {
      if (!st.cur) return;
      const [from, to] = period();
      const u = '/api/customers/' + encodeURIComponent(st.cur) + '/billing/export?format=' + format + '&from=' + from + '&to=' + to;
      const get = () => fetch(u, {credentials: 'same-origin', headers: h.authHeaders()}).then(r => r.ok ? r :
        h.parse(r, get).then(d => {
          if (d instanceof Response) return d;
          throw new Error((d && d.error) || ('HTTP ' + r.status));
        }));
      get().then(r => {
        const cd = r.headers.get('Content-Disposition') || '';
        const m = /filename="([^"]+)"/.exec(cd);
        return r.blob().then(b => [b, m ? m[1] : 'cloop-billing.' + format]);
      }).then(([b, name]) => {
        const href = URL.createObjectURL(b);
        const a = document.createElement('a');
        a.href = href;
        a.download = name;
        a.rel = 'noopener';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(href), 60000);
      }).catch(e => toast('Export failed: ' + errText(e), 'err'));
    }
    const exportCSV = () => exportAs('csv');
    const exportJSON = () => exportAs('json');

    // ── what the hub pushes ─────────────────────────────────────────────────

    function push(data) {
      if (!data) return;
      st.pushes++;
      if (data.withdrawn) {
        st.withdrawn = true;
        st.overview = st.summary = st.usage = st.invoices = st.pushed = null;
        if (h.tab() === 'billing') draw('<p class="deferred-note">Billing is no longer yours to see.</p>');
        return;
      }
      if (data.scope === 'customer' && st.face === 'customer' && Array.isArray(data.allowed)) {
        // allowed is every customer this person administers now: one they
        // no longer do is put away, and one they newly do is offered.
        const allowed = new Set(data.allowed);
        const known = new Set(st.mine.map(c => c.id));
        st.mine = st.mine.filter(c => allowed.has(c.id));
        if (st.cur && !allowed.has(st.cur)) {
          st.summary = st.usage = st.invoices = st.pushed = null;
          st.invoicesFor = '';
          st.cur = st.mine.length ? st.mine[0].id : '';
          if (h.tab() === 'billing') st.cur ? showCustomer(st.cur) : draw('<p class="deferred-note">You administer no active customer.</p>');
          return;
        }
        // Re-read once for each newly allowed customer, never on every push.
        const fresh = data.allowed.filter(id => !known.has(id) && !st.asked.has(id));
        if (fresh.length && h.tab() === 'billing') {
          fresh.forEach(id => st.asked.add(id));
          open();
        }
      }
      let mine = null;
      if (data.scope === 'hub' && data.overview) {
        st.overview = data.overview;
        mine = (data.overview.customers || []).find(c => c.customer.id === st.cur);
        if (mine) mine = Object.assign({}, mine, {period: data.overview.period, hub_currency: data.overview.hub_currency});
        if (h.tab() === 'billing' && st.face === 'hub' && !st.cur) drawOverview();
      } else if (data.scope === 'customer') {
        mine = (data.customers || []).find(c => c.customer.id === st.cur);
        if (mine) mine = Object.assign({}, mine, {period: data.period});
      }
      if (!mine || !st.cur) return;
      st.pushed = {id: st.cur, sum: mine};
      const before = st.summary && st.summary.account;
      st.summary = Object.assign({}, st.summary || {}, mine);
      if (h.tab() !== 'billing') return;
      // Redraw the month and the budget in place; the period below is read
      // again only when it reaches today, once for a burst of pushes.
      drawSummary();
      const after = st.summary.account;
      if (JSON.stringify(before || null) !== JSON.stringify(after || null)) loadInvoices(true);
      if (reachesToday() && !st.refetch) {
        st.refetch = setTimeout(() => { st.refetch = null; if (h.tab() === 'billing' && !document.hidden) loadUsage(); }, 1500);
      }
    }

    // ── the hub administrator's dialogs ─────────────────────────────────────

    function newCustomer() {
      const ov = st.overview || {};
      h.panelAct('executors', 'addPool', {customer: 'new', providers: ov.billing_providers || [], currency: ov.hub_currency || ''});
    }

    function addPool() {
      if (st.cur) h.panelAct('executors', 'addPool', {customer: st.cur});
    }

    // edit opens the dialog that changes how an existing customer is billed:
    // the billing system, the budget and the markup, each saved on its own.
    function edit() {
      const sum = st.summary;
      if (!sum) return;
      const b = sum.budget || {}, a = sum.account;
      const caps = {};
      (b.caps || []).forEach(c => { if (c.source === 'provider') caps[c.scope] = c.cap; });
      el('beTitle').textContent = 'Billing of ' + (sum.customer.name || sum.customer.slug);
      el('beAccount').textContent = a ? 'Billed through ' + ({stripe: 'Stripe', paypal: 'PayPal'}[a.provider] || a.provider) +
        (a.linked ? '' : ' (' + (a.state || 'linking') + ')') + '.' : 'Not billed through a billing system.';
      el('beUnlink').style.display = a ? '' : 'none';
      el('beProvider').value = a ? a.provider : '';
      el('beRef').value = '';
      ['total', 'model', 'compute', 'cloud'].forEach(k => { el('beCap-' + k).value = caps[k] !== undefined ? caps[k] : ''; });
      el('beMode').value = b.mode || 'hard_stop';
      el('beThresholds').value = (b.thresholds || []).join(', ');
      el('beCurrency').textContent = (b.currency || sum.hub_currency || 'USD').toUpperCase();
      el('beMarkup').value = sum.markup_percent || 0;
      el('beReason').value = '';
      beNote('');
      window.openOverlay('bill-edit-overlay', {dismiss: closeEdit, focus: el('beProvider')});
    }

    function closeEdit() { window.closeOverlay('bill-edit-overlay'); }

    function beNote(text, bad) {
      const n = el('beNote');
      n.textContent = text || '';
      n.style.color = bad ? 'var(--red)' : 'var(--muted)';
    }

    const reason = () => (el('beReason').value || '').trim();
    const custBase = () => '/api/customers/' + encodeURIComponent(st.cur);

    function saveLink() {
      const provider = el('beProvider').value;
      if (!provider) { beNote('Choose Stripe or PayPal to bill it through.', true); return; }
      beNote('Asking ' + ({stripe: 'Stripe', paypal: 'PayPal'}[provider] || provider) + '…');
      api(custBase() + '/billing/account', {provider, provider_customer_id: (el('beRef').value || '').trim()}).then(ok)
        .then(() => { beNote('Linked.'); toast('Billing linked', 'ok'); })
        .catch(e => beNote('Not linked: ' + errText(e), true));
    }

    function unlink() {
      if (!confirm('Stop billing ' + (st.summary.customer.slug || 'this customer') + ' through its billing system? An invoice ' +
        'billing system is sent a closing invoice first.')) return;
      apiMethod('DELETE', custBase() + '/billing/account').then(ok)
        .then(() => { beNote('No longer billed through a billing system.'); el('beUnlink').style.display = 'none'; })
        .catch(e => beNote('Not changed: ' + errText(e), true));
    }

    function saveBudget() {
      const caps = {};
      try {
        ['total', 'model', 'compute', 'cloud'].forEach(k => {
          const raw = (el('beCap-' + k).value || '').trim();
          if (raw === '') return;
          const v = Number(raw);
          if (!isFinite(v) || v < 0) throw new Error('The ' + k + ' cap must be a number of 0 or more.');
          caps[k] = v;
        });
      } catch (e) { beNote(e.message, true); return; }
      const th = (el('beThresholds').value || '').split(/[\s,]+/).filter(Boolean).map(Number);
      if (th.some(n => !Number.isInteger(n) || n < 1 || n > 200)) { beNote('Thresholds are whole per cents, 1 to 200.', true); return; }
      const body = {caps, mode: el('beMode').value, reason: reason()};
      if (th.length) body.thresholds = th;
      apiMethod('PUT', custBase() + '/budget', body).then(ok)
        .then(() => { beNote('Budget saved.'); toast('Budget saved', 'ok'); })
        .catch(e => beNote('Not saved: ' + errText(e), true));
    }

    function clearBudget() {
      if (!confirm('Clear the budget caps of ' + (st.summary.customer.slug || 'this customer') + '? Nothing stops its runs for ' +
        'what they cost until a cap is set again.')) return;
      apiMethod('DELETE', custBase() + '/budget', {reason: reason()}).then(ok)
        .then(() => { beNote('Caps cleared.'); ['total', 'model', 'compute', 'cloud'].forEach(k => { el('beCap-' + k).value = ''; }); })
        .catch(e => beNote('Not cleared: ' + errText(e), true));
    }

    function saveMarkup() {
      const v = Number((el('beMarkup').value || '0').trim() || 0);
      if (!isFinite(v) || v < 0 || v > 1000) { beNote('The markup is a per cent from 0 to 1000.', true); return; }
      apiMethod('PUT', custBase() + '/markup', {percent: v, reason: reason()}).then(ok)
        .then(() => { beNote(v ? 'Markup saved: ' + v + '%.' : 'Markup removed.'); toast('Markup saved', 'ok'); })
        .catch(e => beNote('Not saved: ' + errText(e), true));
    }

    return h.mount({open, perms, push, pick, back, pickMine, setPeriod, setCustom, setBy, exportCSV, exportJSON, newCustomer, addPool,
      edit, closeEdit, saveLink, unlink, saveBudget, clearBudget, saveMarkup}, 'billing', `
    <style>
      .bill-root{--s1:#3987e5;--s2:#d95926;--s3:#199e70;--s4:#c98500;--s5:#d55181;--s6:#008300;--s7:#9085e9;--s8:#8b949e}
      [data-theme="light"] .bill-root{--s1:#2a78d6;--s2:#eb6834;--s3:#1baf7a;--s4:#eda100;--s5:#e87ba4;--s6:#008300;--s7:#6250d6;--s8:#656d76}
      .bill-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px}
      .bill-name{text-transform:none;letter-spacing:0;font-size:15px;color:var(--text);overflow-wrap:anywhere;min-width:0;flex:0 1 auto}
      .bill-link{overflow-wrap:anywhere}
      .bill-actions{display:inline-flex;flex-wrap:wrap;gap:6px;margin-left:auto}
      .bill-new{margin-left:auto}
      .bill-sub{font-size:11.5px;color:var(--muted);font-weight:400}
      .bill-note{font-size:12px;color:var(--muted);margin:8px 0;line-height:1.5;overflow-wrap:anywhere}
      .bill-hold{font-size:12px;color:var(--red);margin:4px 0}
      .bill-h3{font-size:13px;font-weight:600;margin:18px 0 8px}
      .bill-tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:8px;margin:10px 0}
      .bill-tile{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:10px 12px;min-width:0}
      .bill-tile-label{font-size:11.5px;color:var(--muted);overflow-wrap:anywhere}
      .bill-tile-value{font-size:16px;font-weight:600;margin:2px 0;overflow-wrap:anywhere}
      .bill-root .table-scroll{overflow-x:auto;max-width:100%;-webkit-overflow-scrolling:touch}
      .bill-table{width:100%;border-collapse:collapse;font-size:12.5px;min-width:560px}
      .bill-wide{min-width:760px}
      .bill-table th{text-align:left;font-weight:600;color:var(--muted);font-size:11.5px;padding:6px 8px;border-bottom:1px solid var(--border);white-space:nowrap}
      .bill-table td{padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top}
      .bill-num{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
      .bill-ref{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;overflow-wrap:anywhere;min-width:180px;max-width:420px}
      .bill-link{background:none;border:0;padding:0;color:var(--accent);font:inherit;font-weight:600;cursor:pointer;text-align:left}
      .bill-link:hover{text-decoration:underline}
      .bill-split{display:flex;gap:2px;height:4px;margin-top:4px;min-width:60px}
      .bill-split span{border-radius:2px;min-width:2px}
      .bill-meter{height:6px;border-radius:3px;background:var(--border);overflow:hidden;min-width:60px;margin:3px 0}
      .bill-meter span{display:block;height:100%;border-radius:3px}
      .bill-caps{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:8px 16px}
      .bill-cap-head{display:flex;justify-content:space-between;gap:8px;font-size:12px;flex-wrap:wrap}
      .bill-list{font-size:12px;margin:6px 0 6px 18px;line-height:1.6;overflow-wrap:anywhere}
      .bill-filters{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:16px 0 6px}
      .bill-date{width:auto;max-width:160px}
      .bill-chart-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px;justify-content:space-between}
      .bill-seg{display:inline-flex;gap:4px}
      .bill-legend{display:flex;flex-wrap:wrap;gap:4px 14px;list-style:none;margin:6px 0;padding:0;font-size:12px;color:var(--text)}
      .bill-legend li{display:flex;align-items:center;gap:6px;min-width:0;overflow-wrap:anywhere}
      .bill-key{width:10px;height:10px;border-radius:2px;flex:none}
      .bill-chart{position:relative;overflow-x:auto;max-width:100%}
      .bill-svg{display:block;max-width:100%;height:auto}
      .bill-grid{stroke:var(--border);stroke-width:1}
      .bill-base{stroke:var(--muted);stroke-width:1}
      .bill-axis{fill:var(--muted);font-size:10.5px;font-variant-numeric:tabular-nums}
      .bill-col{outline:none;cursor:default}
      .bill-col:focus-visible rect:first-child,.bill-col:hover rect:first-child{fill:var(--border);fill-opacity:.35}
      .bill-tip{position:absolute;z-index:2;width:220px;background:var(--bg);border:1px solid var(--border);border-radius:var(--radius);
        padding:6px 8px;font-size:12px;line-height:1.45;color:var(--text);pointer-events:none;box-shadow:0 2px 8px rgba(0,0,0,.25)}
      .bill-details{margin:8px 0;font-size:12px}
      .bill-details summary{cursor:pointer;color:var(--muted)}
      .bill-stale{opacity:.55;transition:opacity .2s}
    </style>
    <div class="section bill-root" id="billRoot"><p class="deferred-note">Loading…</p></div>
    `, `
      <div id="bill-edit-overlay" data-overlay="flex" data-dismiss="closeEdit" aria-labelledby="beTitle" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:50;align-items:center;justify-content:center">
        <div style="background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:20px;width:560px;max-width:95vw;max-height:90vh;overflow:auto">
          <h2 id="beTitle" style="font-size:15px;font-weight:600;margin-bottom:10px">Billing</h2>
          <h3 style="font-size:13px;font-weight:600;margin:0 0 4px">Billing system</h3>
          <p id="beAccount" style="font-size:12px;color:var(--muted);margin-bottom:8px"></p>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="beProvider">Bill it through</label>
              <select class="form-input form-select" id="beProvider">
                <option value="">Choose…</option><option value="stripe">Stripe</option><option value="paypal">PayPal</option>
              </select>
            </div>
            <div class="form-group">
              <label class="form-label" for="beRef">Existing account (optional)</label>
              <input class="form-input" id="beRef" maxlength="255" autocomplete="off" spellcheck="false" placeholder="cus_… or an invoice reference">
            </div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px">
            <button class="btn primary" data-act="saveLink">Link</button>
            <button class="btn danger" id="beUnlink" data-act="unlink">Stop billing…</button>
          </div>
          <h3 style="font-size:13px;font-weight:600;margin:0 0 4px">Monthly budget in <span id="beCurrency">USD</span></h3>
          <div class="form-row">
            <div class="form-group"><label class="form-label" for="beCap-total">Total</label><input class="form-input" id="beCap-total" type="number" min="0" step="any" inputmode="decimal"></div>
            <div class="form-group"><label class="form-label" for="beCap-model">Models</label><input class="form-input" id="beCap-model" type="number" min="0" step="any" inputmode="decimal"></div>
          </div>
          <div class="form-row">
            <div class="form-group"><label class="form-label" for="beCap-compute">Executor time</label><input class="form-input" id="beCap-compute" type="number" min="0" step="any" inputmode="decimal"></div>
            <div class="form-group"><label class="form-label" for="beCap-cloud">Cloud</label><input class="form-input" id="beCap-cloud" type="number" min="0" step="any" inputmode="decimal"></div>
          </div>
          <div class="form-row">
            <div class="form-group">
              <label class="form-label" for="beMode">At a cap</label>
              <select class="form-input form-select" id="beMode"><option value="hard_stop">Stop its runs</option><option value="allow_overage">Only alert</option></select>
            </div>
            <div class="form-group">
              <label class="form-label" for="beThresholds">Alert at (%)</label>
              <input class="form-input" id="beThresholds" spellcheck="false" placeholder="50, 80, 100">
            </div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px">
            <button class="btn primary" data-act="saveBudget">Save budget</button>
            <button class="btn" data-act="clearBudget">Clear caps…</button>
          </div>
          <h3 style="font-size:13px;font-weight:600;margin:0 0 4px">Markup on its cloud cost</h3>
          <div class="form-row">
            <div class="form-group"><label class="form-label" for="beMarkup">Per cent</label><input class="form-input" id="beMarkup" type="number" min="0" max="1000" step="any" inputmode="decimal"></div>
            <div class="form-group" style="align-self:end"><button class="btn primary" data-act="saveMarkup">Save markup</button></div>
          </div>
          <div class="form-group">
            <label class="form-label" for="beReason">Reason, for the audit trail (optional)</label>
            <input class="form-input" id="beReason" maxlength="500" autocomplete="off">
          </div>
          <p id="beNote" role="status" style="font-size:12px;color:var(--muted);min-height:1.4em;overflow-wrap:anywhere"></p>
          <div class="modal-footer"><button class="btn" data-act="closeEdit">Close</button></div>
        </div>
      </div>
    `);
  };
})();
