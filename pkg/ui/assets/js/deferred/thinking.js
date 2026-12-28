// ── Watching an agent think (Task 20559) ────────────────────────────────────
//
// The run of a project that exposes thinking prints what its agent thinks, says
// and does as lines of its output (pkg/activity). The bundle shows that output
// as the text it is; this draws it so that it can be followed:
//
//   - in Live Output, thoughts, answers and tool calls apart from one another
//     and from the run's own lines, each under the task and the sub-agent it is
//     from. "Thinking only" leaves the thoughts.
//   - under each running task in the Tasks tab, what its agent is doing now, and
//     since when once that is a while.
//   - in the details of a running task, that task's alone, as it happens.
//
// Fetched when the project on screen has the option on (renderLiveLog,
// 04-realtime.js), and kept from then on: it draws output without a thought in
// it as well as any.
//
// Everything it draws was written by a model, about files it was not told to
// trust. None of it is ever markup: it goes into text nodes, those of
// deferred/markdown.js for what an agent thinks and says, which is Markdown
// (Task 20560). Until that script is here, and without it, that is text too.
(function () {
  'use strict';

  // One line of activity, as pkg/activity writes it.
  const LINE = /^  (💭|💬|🔧|✗|⏳)(?:#(\d+))?(?:‹([^›]*)›)?(?: (.*))?$/u;
  const KIND = {'💭': 'think', '💬': 'say', '🔧': 'tool', '✗': 'fail', '⏳': 'wait'};
  // As many lines as the bundle keeps of the text, and how many of the run's own
  // go into one element, so that the oldest can be dropped piece by piece.
  const MAX_LINES = 500, RAW_LINES = 40;
  // How many elements from the end an agent's thought may still grow. Agents at
  // work at the same time print in turns, a few words each; within these, every
  // one's words stay together instead of beginning anew at each turn.
  const NEAR = 6;

  window.cloopThinkingPanel = function (h) {
    const $ = id => document.getElementById(id);
    const mk = (tag, cls, text) => {
      const el = document.createElement(tag);
      if (cls) el.className = cls;
      if (text) el.textContent = text;
      return el;
    };

    // blocks are what is on screen, oldest first: a stretch of one agent's
    // thinking or of what it says, a tool call, or lines of the run's own.
    let blocks = [], lines = 0;
    // What of the output has been drawn, and the start of its last line.
    let seen = null, tail = '';
    // For each task, the block it was last heard in, and when; 0 for what was
    // there before this page. And for each agent its last block.
    let now = {}, heard = {};
    let running = false, live = false, quietSince = 0;
    let list, rest, cursor, note, only;
    // The live section of the task details, while they are open on a task.
    let open = null;
    // What draws Markdown, once it is here, and the blocks whose text has grown
    // since they were drawn: a block is drawn once for all the lines that came
    // together.
    let md = null;
    const grown = new Set();

    styles();
    h.panel('markdown').then(p => {
      md = p;
      blocks.forEach(b => grown.add(b));
      // Drawn anew it is higher or lower: whoever was at the end stays there.
      const ends = [$('liveOutputBox'), open && open.list].filter(el => el && atEnd(el));
      write();
      ends.forEach(el => { el.scrollTop = el.scrollHeight; });
    }, () => {});
    setInterval(() => { if (running && !document.hidden) tick(); }, 1000);

    function styles() {
      if ($('tvStyle')) return;
      const st = mk('style');
      st.id = 'tvStyle';
      st.textContent =
        '.tv{white-space:pre-wrap;word-break:normal;overflow-wrap:anywhere}' +
        '.tv-think,.tv-say{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;font-size:13px;line-height:1.5;' +
          'margin:6px 0;padding-left:10px;border-left:2px solid #39c5cf}' +
        '.tv-think{color:#a9b8c9;font-style:italic;border-color:#bc8cff}' +
        // The mark an answer or a thought begins with is on its first line.
        '.tv>div,.tv .md>p:first-child{display:inline}.tv .md>p:first-child+*{margin-top:9px}' +
        '.tv .md a{color:#79c0ff}' +
        '.tv-tool,.tv-wait{color:#8b949e}' +
        '.tv-tool b{color:#79c0ff}' +
        '.tv-fail{color:#ffa198}' +
        '.tv-head{font:11px/1.5 "SF Mono",Consolas,Menlo,monospace;color:#8b949e;margin-right:8px;user-select:none}' +
        '.tv-only .tv:not(.tv-think){display:none}' +
        '.tv-toggle[aria-pressed="true"]{color:var(--purple);font-weight:600}' +
        '.tv-note{font-size:12px;color:var(--muted);margin:-2px 0 8px}' +
        '.tv-now{display:flex;gap:8px;font-size:12px;color:var(--muted);margin-top:4px;min-width:0}' +
        '.tv-now span:first-child{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}' +
        '.tv-now span:last-child{flex-shrink:0}' +
        '.tv-task{background:var(--terminal-bg);color:#cdd9e5;border:1px solid var(--border);border-radius:var(--radius);' +
          'padding:6px 12px;max-height:min(340px,45vh);overflow-y:auto;font-family:"SF Mono",Consolas,Menlo,monospace;' +
          'font-size:12px;line-height:1.6}';
      document.head.appendChild(st);
    }

    // ── reading the output ──────────────────────────────────────────────────

    function add(text) {
      const all = (tail + text).split('\n');
      tail = all.pop();
      all.forEach(line);
      write();
      while (lines > MAX_LINES && blocks.length > 1) {
        const b = blocks.shift();
        lines -= b.n;
        b.els.forEach(el => el.remove());
      }
      // A line whose end has not arrived is shown as far as it goes, unless it is
      // indented, as activity is: that comes a line at a time.
      rest.textContent = tail[0] === ' ' ? '' : tail;
    }

    function line(l) {
      lines++;
      const last = blocks[blocks.length - 1];
      const m = LINE.exec(l);
      if (!m) {
        if (last && !last.glyph && last.n < RAW_LINES) grow(last, '\n' + l);
        else block({kind: 'raw', text: l});
        return;
      }
      const kind = KIND[m[1]], task = +m[2] || 0, who = m[3] || '';
      let text = m[4] || '', tool = '';
      quietSince = 0;
      // A piece that ends with a space, or the mark of a word cut in two, is
      // continued by the next line of the same agent.
      const more = /[ ​]$/.test(text);
      if (more) text = text.replace(/​$/, '');
      const agent = task + who;
      let b = heard[agent];
      if (kind === 'think' || kind === 'say') {
        if (b && b.kind === kind && blocks.slice(-NEAR).includes(b)) grow(b, (b.more ? '' : '\n') + text);
        else b = block({kind, task, who, glyph: m[1], text});
        b.more = more;
      } else {
        if (kind !== 'wait') {
          const at = text.indexOf(' ');
          tool = at < 0 ? text : text.slice(0, at);
          text = at < 0 ? '' : text.slice(at);
        }
        b = block({kind, task, who, glyph: m[1], tool, text});
      }
      heard[agent] = b;
      if (task) now[task] = {b, at: live ? Date.now() : 0};
    }

    function block(b) {
      Object.assign(b, {n: 1, els: [], nodes: []});
      blocks.push(b);
      put(b, list);
      if (open && b.glyph && b.task === open.task) put(b, open.list);
      return b;
    }

    // put draws b at the end of parent, and remembers the text to extend.
    function put(b, parent) {
      const el = mk('div', 'tv tv-' + b.kind);
      if (b.glyph) {
        const head = b.glyph + (b.task && parent === list ? ' #' + b.task : '') + (b.who ? ' ' + b.who : '');
        el.appendChild(mk('span', 'tv-head', head));
      }
      if (b.tool) el.appendChild(mk('b', '', b.tool));
      if (prose(b)) {
        b.nodes.push(el.appendChild(mk('div')));
        grown.add(b);
      } else b.nodes.push(el.appendChild(document.createTextNode(b.text)));
      b.els.push(parent.appendChild(el));
    }

    const prose = b => b.kind === 'think' || b.kind === 'say';

    function grow(b, text) {
      b.n++;
      b.text += text;
      if (prose(b)) grown.add(b);
      else b.nodes.forEach(n => n.appendData(text));
    }

    // write puts on screen what the blocks of thoughts and answers have come to.
    // One that goes on may have opened a mark whose end is still to come.
    function write() {
      grown.forEach(b => {
        if (!prose(b)) return;
        // Those of a task's details closed since are gone from the page.
        b.nodes = b.nodes.filter(n => n.isConnected);
        b.nodes.forEach(n => {
          if (md) md.into(n, b.text, {cut: b.more});
          else n.textContent = b.text;
        });
      });
      grown.clear();
    }

    // ── Live Output ─────────────────────────────────────────────────────────

    // draw shows text, the output as the bundle has it. chunk is what was just
    // appended to it, and undefined when it is another text altogether, or the
    // same.
    function draw(text, isRunning, chunk) {
      const box = $('liveOutputBox');
      if (!box) return;
      running = isRunning;
      controls(box);
      if (!text && !running) {
        box.textContent = ''; // the stylesheet says that there is nothing yet
        list = seen = null;
        now = {};
        heard = {};
      } else {
        if (!list || list.parentNode !== box) {
          box.textContent = '';
          list = box.appendChild(mk('div'));
          rest = box.appendChild(mk('span'));
          cursor = box.appendChild(mk('span', 'live-cursor'));
          cursor.setAttribute('aria-hidden', 'true');
          seen = null;
        }
        if (text !== seen) {
          const stick = open && atEnd(open.list);
          live = chunk !== undefined && seen !== null;
          if (!live) {
            list.textContent = tail = '';
            blocks = [];
            lines = 0;
            now = {};
            heard = {};
            open = null; // drawn afresh below
          }
          add(live ? chunk : text);
          seen = text;
          if (stick && open) open.list.scrollTop = open.list.scrollHeight;
        }
        cursor.style.display = running ? '' : 'none';
      }
      section();
      tick();
    }

    const atEnd = el => el.scrollHeight - el.scrollTop - el.clientHeight < 40;

    function controls(box) {
      const head = box.parentNode.querySelector('.live-output-header');
      if (!head || (only && only.isConnected)) return;
      only = mk('button', 'live-output-clear tv-toggle', '💭 Thinking only');
      only.title = 'Leave out what the agent says, the tools it calls and the run’s own lines';
      only.setAttribute('aria-pressed', 'false');
      only.onclick = () => {
        const on = box.classList.toggle('tv-only');
        only.setAttribute('aria-pressed', String(on));
        box.scrollTop = box.scrollHeight;
      };
      head.insertBefore(only, head.querySelector('[data-action="clearLiveLog"]'));
      note = mk('div', 'tv-note');
      note.setAttribute('role', 'status');
      box.parentNode.insertBefore(note, box);
    }

    // ── what each agent is doing now ────────────────────────────────────────

    // A plan can have thousands of tasks, and this runs every second and with
    // every piece of output: only the rows of those at work are looked for.
    function tick() {
      const s = h.tl.state() || {};
      const busy = !running ? [] : ((s.plan && s.plan.tasks) || []).filter(t => t.status === 'in_progress' && now[t.id]);
      document.querySelectorAll('#taskListFull .tv-now').forEach(el => {
        if (!busy.some(t => String(t.id) === el.dataset.task)) el.remove();
      });
      busy.forEach(t => {
        const row = document.querySelector('#taskListFull .task-item[data-task-id="' + t.id + '"] .task-body');
        if (!row) return;
        let el = row.querySelector('.tv-now');
        if (!el) {
          el = row.appendChild(mk('div', 'tv-now'));
          el.dataset.task = t.id;
          el.appendChild(mk('span'));
          el.appendChild(mk('span'));
        }
        el.firstChild.textContent = doing(now[t.id].b);
        el.lastChild.textContent = since(now[t.id].at);
      });
      if (open) open.age.textContent = running && now[open.task] ? since(now[open.task].at) : '';
      // The option was switched on, a run is going, and nothing has come of it:
      // say why, once that has gone on for a while.
      const silent = running && s.expose_thinking && !blocks.some(b => b.glyph);
      quietSince = silent ? quietSince || Date.now() : 0;
      if (note) {
        note.textContent = silent && Date.now() - quietSince > 15000
          ? 'Nothing shown yet. A call to the model that was going when this was switched on stays as it was; the next one is shown. ' +
            'A run on a device or in a cluster shows it from its next start on.' : '';
      }
    }

    // doing is b in one line: the sentence a thought has got to, or the tool.
    function doing(b) {
      let s = b.text.slice(-600).replace(/\s+/g, ' ').trim();
      if (!b.tool) {
        if (md) s = md.line(s);
        const at = s.lastIndexOf('. ', s.length - 30);
        if (at >= 0) s = s.slice(at + 2);
        if (s.length > 160) s = '…' + s.slice(-160);
      }
      return b.glyph + ' ' + (b.who ? b.who + ': ' : '') + (b.tool ? b.tool + ' ' : '') + s;
    }

    // since says how long ago at was, once that is worth saying: a tool that
    // runs for minutes prints nothing while it does.
    function since(at) {
      const n = at ? Math.floor((Date.now() - at) / 1000) : 0;
      if (n < 5) return '';
      return 'for ' + (n < 60 ? n + 's' : n < 3600 ? Math.floor(n / 60) + 'm ' + n % 60 + 's' :
        Math.floor(n / 3600) + 'h ' + Math.floor(n % 3600 / 60) + 'm');
    }

    // section fills #td-think, which the details of a running task have
    // (12-task-crud.js), and keeps it filled: later blocks of the task are drawn
    // into it as they come.
    function section() {
      const el = $('td-think');
      if (!el) { open = null; return; }
      if (open && open.el === el) return;
      el.textContent = '';
      const title = el.appendChild(mk('h3', '', 'What its agent is doing '));
      open = {el, task: +el.dataset.task, age: title.appendChild(mk('span', 'td-trunc-note')), list: mk('div', 'tv-task')};
      const mine = blocks.filter(b => b.glyph && b.task === open.task);
      el.appendChild(open.list);
      if (!mine.length) open.list.appendChild(mk('div', 'tv tv-wait', 'Nothing yet. What it thinks, says and does appears here as it happens.'));
      mine.forEach(b => put(b, open.list));
      write();
      open.list.scrollTop = open.list.scrollHeight;
    }

    return {draw, section};
  };
})();
