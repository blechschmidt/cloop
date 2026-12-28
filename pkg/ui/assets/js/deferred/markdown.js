// ── What agents write, as Markdown (Task 20560) ─────────────────────────────
//
// Agents write Markdown, and the dashboard showed its marks: a summary read
// "**Root cause:** the `timer` fires twice". This draws the text the way it was
// meant wherever a task's output is shown: a task's details, a step of the
// event history, what an agent says while it works, a Markdown file a run
// attached, and the glasses' view of a task. The page puts the text on screen
// as text and marks the element data-md, and show() replaces it. Where this
// script cannot be fetched, the text stays readable as it was.
//
// The text was written by a model, about files and pages nobody vouched for.
// Drawing it gives it nothing that it did not have as text:
//
//   - None of it is ever markup. Elements are made here, from a fixed set and
//     with no attribute taken from the text but a link's address; everything
//     else goes into text nodes. HTML in the text is shown, not run.
//   - Nothing is loaded. An image is drawn as a link to it: fetching it would
//     tell its server that and when somebody reads this, and an address made up
//     by an agent can carry what the agent has read.
//   - A link goes to http, https or mailto, and says where when its text claims
//     to be another address. Any other target is shown as text.
//   - Drawing takes time in proportion to the text, and nests no deeper than
//     MAX_DEPTH, whatever the text is. Nothing below may look for something
//     from every place in the text to its end: that is what makes a parser hang
//     on a line of a hundred thousand brackets.
//
// The grammar is CommonMark's, by CommonMark's own algorithm, with GitHub's
// tables, task lists, ~~deletions~~ and bare addresses. Where it departs from
// both, it is to keep output as it was written: a line break stays one, a line
// keeps its indentation, and the stars and underscores of a path are its own
// (pkg/*/x.go, pkg/__init__.py).
//
// It runs outside the dashboard's IIFE and puts nothing on window but its
// factory, which takes no helpers: the glasses page has none to give.
(function () {
  'use strict';

  // A longer text stays plain. The hub sends 256 KB of a task's output at most.
  const MAX_TEXT = 300000;
  // How deep quotes and lists may nest, and marks within a line; what nests
  // deeper is drawn at that depth. Browsers lay elements out recursively, and a
  // phone has room for no more.
  const MAX_DEPTH = 16;

  const SPACE = /\s/, PUNCT = /[\p{P}\p{S}]/u, ESCAPABLE = /[!-/:-@[-`{-~]/;
  const isBlank = c => c === ' ' || c === '\t';

  // ── blocks ────────────────────────────────────────────────────────────────
  //
  // A tree of which the newest branch is open. A line is matched against the
  // open blocks from the outside in, then may start new ones, and the rest of
  // it is text. A block has its type t, its parent up, its depth d and its
  // first and last line a and z; then either kids, the blocks in it, or l, its
  // lines.

  // DEF is a definition of a reference: [label]: https://… "title". Only of an
  // address that can be linked to, so that a line of a log ("[WARN]: retrying")
  // is not taken for one.
  const DEF = /^\[((?:[^\\[\]]|\\.){1,300})\]:[ \t]*<?((?:https?:\/\/|mailto:)[^\s<>]+)>?(?:[ \t]+("[^"]*"|'[^']*'|\([^()]*\)))?[ \t]*$/i;
  const label = s => s.trim().toLowerCase().replace(/\s+/g, ' ');

  function parse(text, refs) {
    const doc = {t: 'doc', d: 0, kids: [], open: true};
    // tip is the innermost open block, ln the line being read and no its number.
    let tip = doc, ln = '', no = 0;
    // How far ln is read, in characters and in columns; half says that the tab
    // at off is read in part.
    let off = 0, col = 0, half = false;
    // The next character that is no space, its column, how far it is indented
    // from here, and whether there is none.
    let at = 0, atCol = 0, indent = 0, blank = false;
    // The innermost open block the line belongs to, and whether those below it
    // are closed yet.
    let matched = doc, closed = true;

    function look() {
      for (at = off, atCol = col; isBlank(ln[at]); at++) atCol += ln[at] === '\t' ? 4 - atCol % 4 : 1;
      indent = atCol - col;
      blank = at >= ln.length;
    }
    // skip reads n characters, or with cols n columns.
    function skip(n, cols) {
      while (n > 0 && off < ln.length) {
        const w = ln[off] === '\t' ? 4 - col % 4 : 1;
        half = !!cols && w > n;
        col += half ? n : w;
        if (!half) off++;
        n -= cols ? w : 1;
      }
    }
    const toText = () => { off = at; col = atCol; half = false; };
    const rest = () => half ? ' '.repeat(4 - col % 4) + ln.slice(off + 1) : ln.slice(off);

    function close(b, z) {
      b.open = false;
      b.z = z;
      const last = b.kids && b.kids[b.kids.length - 1];
      if (b.t === 'item' || b.t === 'list') b.z = last ? last.z : b.a;
      if (b.t === 'code' && !b.fence) {
        let n = b.l.length;
        while (n && !b.l[n - 1].trim()) n--;
        b.l.length = n;
        b.z = b.a + n - 1;
      }
      if (b.t === 'list') {
        const gap = (k, i, all) => i + 1 < all.length && k.z !== all[i + 1].a - 1;
        b.loose = b.kids.some((it, i, all) => gap(it, i, all) || it.kids.some(gap));
      }
      tip = b.up;
      if (b.t === 'p') define(b);
    }

    // define takes the definitions a paragraph begins with out of it, each into
    // a block of its own.
    function define(p) {
      const found = [];
      for (let m; found.length < p.l.length && (m = DEF.exec(p.l[found.length]));) {
        // The first of a name counts; another is text like any other.
        const key = label(m[1]), no = p.a + found.length, first = key && !refs.has(key);
        if (first) refs.set(key, {to: unescape(m[2]), title: m[3] ? unescape(m[3].slice(1, -1)) : ''});
        found.push({t: 'def', key: first ? key : '', l: [m[0]], a: no, z: no});
      }
      if (!found.length) return;
      p.l = p.l.slice(found.length);
      p.a += found.length;
      p.up.kids.pop();
      for (const d of found) p.up.kids.push(d);
      if (p.l.length) p.up.kids.push(p);
    }

    function add(t, more) {
      // A list holds items and nothing else, and a block of text no blocks.
      while (tip.t === 'list' ? t !== 'item' : !tip.kids) close(tip, no - 1);
      const b = Object.assign({t, up: tip, d: tip.d + 1, a: no, z: no, open: true}, more);
      tip.kids.push(b);
      return tip = b;
    }
    // unmatched closes what the line does not belong to: it is no lazy
    // continuation of a paragraph in there after all.
    function unmatched() {
      while (!closed && tip !== matched) close(tip, no - 1);
      closed = true;
    }

    // goesOn reads what makes the line part of the open block b, if it is: 0 if
    // it is not, 2 when the line ended the block.
    function goesOn(b) {
      switch (b.t) {
        case 'list':
          return 1;
        case 'quote':
          if (indent > 3 || ln[at] !== '>') return 0;
          toText();
          skip(1);
          if (isBlank(ln[off])) skip(1, true);
          return 1;
        case 'item':
          if (blank && b.kids.length) toText();
          else if (!blank && indent >= b.pad) skip(b.pad, true);
          else return 0;
          return 1;
        case 'p': case 'table':
          return blank ? 0 : 1;
        case 'code':
          if (b.fence) {
            const m = indent < 4 && ln[at] === b.fence && /^(`{3,}|~{3,})[ \t]*$/.exec(ln.slice(at));
            if (m && m[1].length >= b.n) { close(b, no); return 2; }
            for (let i = b.ind; i > 0 && isBlank(ln[off]); i--) skip(1, true);
          } else if (indent > 3) skip(4, true);
          else if (blank) toText();
          else return 0;
          return 1;
      }
      return 0;
    }

    // starts begins a block at the line's next character, inside b: 0 if none
    // begins there, 1 for one that holds blocks, 2 for one the rest of the line
    // is text of, 3 when the whole line is read.
    function starts(b) {
      if (indent > 3) {
        if (blank || tip.t === 'p' || b.t === 'table') return 0;
        skip(4, true);
        unmatched();
        add('code', {l: []});
        return 2;
      }
      if (blank) return 0;
      const c = ln[at], s = ln.slice(at), deep = b.d >= MAX_DEPTH;
      let m;
      if (c === '>' && !deep) {
        toText();
        skip(1);
        if (isBlank(ln[off])) skip(1, true);
        unmatched();
        add('quote', {kids: []});
        return 1;
      }
      if (c === '#' && (m = /^#{1,6}(?=[ \t]|$)/.exec(s))) {
        // Without the #s a heading may be closed with.
        let h = s.slice(m[0].length).trim(), e = h.length;
        while (h[e - 1] === '#') e--;
        if (!e || isBlank(h[e - 1])) h = h.slice(0, e).trimEnd();
        unmatched();
        add('h', {n: m[0].length, l: [h]});
        return 3;
      }
      if ((c === '`' || c === '~') && (m = /^(?:`{3,}(?!.*`)|~{3,})/.exec(s))) {
        unmatched();
        add('code', {fence: c, n: m[0].length, info: s.slice(m[0].length).trim(), ind: indent, l: []});
        return 3;
      }
      if (b.t === 'p' && /^(?:=+|-+)[ \t]*$/.test(s)) {
        b.t = 'h';
        b.n = c === '=' ? 1 : 2;
        return 3;
      }
      if (/^(?:(?:\*[ \t]*){3,}|(?:_[ \t]*){3,}|(?:-[ \t]*){3,})$/.test(s)) {
        unmatched();
        add('hr');
        return 3;
      }
      m = /^(?:[-+*]|(\d{1,9})([.)]))(?=[ \t]|$)/.exec(s);
      // In the middle of a paragraph, only a list that cannot be prose.
      if (!m || deep || (b.t === 'p' && (!s.slice(m[0].length).trim() || (m[1] && +m[1] !== 1)))) {
        return b.t === 'p' && table(b, s) ? 3 : 0;
      }
      const w = m[0].length, ind = indent, mark = m[2] || m[0];
      toText();
      skip(w, true);
      const col0 = col, off0 = off;
      do skip(1, true); while (col - col0 < 5 && isBlank(ln[off]));
      let pad = col - col0;
      if (pad > 4 || pad < 1 || off >= ln.length) {
        pad = 1;
        col = col0;
        off = off0;
        half = false;
        if (isBlank(ln[off])) skip(1, true);
      }
      unmatched();
      if (tip.t !== 'list' || tip.mark !== mark) add('list', {mark, n: m[1] && +m[1], kids: []});
      add('item', {n: m[1] && +m[1], pad: ind + w + pad, kids: []});
      return 1;
    }

    // table makes the last line of the paragraph p the header of a table, if s
    // is a delimiter row with as many cells.
    function table(p, s) {
      if (!s.includes('|') || !/^\|?[ \t]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$/.test(s)) return false;
      const align = cells(s).map(c => (c[0] === ':' ? 1 : 0) + (c[c.length - 1] === ':' ? 2 : 0));
      const head = row(p.l[p.l.length - 1], align.length);
      if (head.length !== align.length) return false;
      p.l.pop();
      if (!p.l.length) {
        p.up.kids.pop();
        tip = p.up;
      } else close(p, no - 2);
      add('table', {a: no - 1, align, head, l: []});
      return true;
    }

    // A paragraph's lines keep their indentation beyond its first line's.
    const line = p => p.l.push(' '.repeat(Math.max(0, indent - p.ind)) + ln.slice(at));

    lines: for (ln of text.split('\n')) {
      no++;
      off = col = 0;
      half = false;
      let b = doc;
      for (let k; (k = b.kids && b.kids[b.kids.length - 1]) && k.open; b = k) {
        look();
        const r = goesOn(k);
        if (r === 2) continue lines;
        if (!r) break;
      }
      matched = b;
      closed = b === tip;
      let r = b.t === 'code' ? 2 : 1;
      while (r === 1) {
        look();
        r = starts(b);
        if (r === 3) continue lines;
        if (r) b = tip;
      }
      if (!closed && !blank && tip.t === 'p') { line(tip); continue; }
      unmatched();
      if (b.t === 'code') b.l.push(rest());
      else if (b.t === 'table') b.l.push(ln.slice(at));
      else if (b.t === 'p') line(b);
      else if (!blank) line(add('p', {ind: indent, l: []}));
    }
    while (tip !== doc) close(tip, no);
    return doc;
  }

  // cells splits a table's row at its pipes; \| is a pipe in a cell. With code,
  // so is one in a code span, which GitHub splits at as well and which agents
  // write all the same.
  function cells(s, code) {
    const out = [];
    let cell = '', ticks = false;
    s = s.trim();
    for (let i = s[0] === '|' ? 1 : 0; i < s.length; i++) {
      if (s[i] === '\\' && s[i + 1] === '|') { cell += '|'; i++; continue; }
      if (s[i] === '|' && !ticks) { out.push(cell.trim()); cell = ''; continue; }
      if (code && s[i] === '`') ticks = !ticks;
      cell += s[i];
    }
    if (cell.trim()) out.push(cell.trim());
    return out;
  }
  function row(s, n) {
    const r = cells(s), c = r.length > n ? cells(s, true) : r;
    return c.length === n ? c : r;
  }

  // ── within a block ────────────────────────────────────────────────────────
  //
  // The text becomes a list of tokens: text (s), code, addresses, brackets, and
  // runs of marks, which are matched to one another as they close and note the
  // elements they open and close in op and cl. The elements are made last.

  const PLAIN = /[^\\`*_~[\]!<&:]+/y;
  const BARE = /:\/\/[^\s<>`"|[\]]+/y;
  const ANGLE = /<((?:https?:\/\/|mailto:)[^\s<>]*)>/iy;
  const BR = /<br\s?\/?>/iy;
  const ENTITY = /&(?:#(\d{1,7})|#x([\da-f]{1,6})|([a-z][a-z\d]{1,9}));/iy;
  const LABEL = /\[((?:[^\\[\]]|\\.){0,300})\]/y;
  const TARGET = /<((?:[^<>\n\\]|\\.)*)>/y;
  const TITLE = /"((?:[^"\\]|\\[^])*)"|'((?:[^'\\]|\\[^])*)'|\(((?:[^()\\]|\\[^])*)\)/y;
  const NAMED = {amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00a0', hellip: '…', ndash: '–', mdash: '—',
    lsquo: '‘', rsquo: '’', ldquo: '“', rdquo: '”', laquo: '«', raquo: '»', larr: '←', rarr: '→', uarr: '↑', darr: '↓',
    harr: '↔', times: '×', divide: '÷', minus: '−', plusmn: '±', le: '≤', ge: '≥', ne: '≠', asymp: '≈', infin: '∞',
    middot: '·', bull: '•', deg: '°', micro: 'µ', euro: '€', pound: '£', copy: '©', reg: '®', trade: '™', sect: '§',
    para: '¶', check: '✓', cross: '✗'};

  const exec = (re, s, i) => { re.lastIndex = i; return re.exec(s); };

  // entity is the character a character reference stands for, or '' for one
  // that is none here.
  function entity(m) {
    if (m[3]) return {}.hasOwnProperty.call(NAMED, m[3]) ? NAMED[m[3]] : '';
    const n = m[1] ? +m[1] : parseInt(m[2], 16);
    return n && n <= 0x10ffff && (n < 0xd800 || n > 0xdfff) ? String.fromCodePoint(n) : '\ufffd';
  }
  const unescape = s => s.replace(/\\([!-/:-@[-`{-~])|&(?:#(\d{1,7})|#x([\da-f]{1,6})|([a-z][a-z\d]{1,9}));/gi,
    (all, c, ...ref) => c || entity([all, ...ref]) || all);

  // address is u as a link may have it, or null: a whole address of http, https
  // or mail, without a user's name in it, since https://github.com@example.net/
  // is a page of example.net.
  function address(u) {
    try {
      const a = new URL(u);
      return /^(?:https?|mailto):$/.test(a.protocol) && !a.username && !a.password ? a : null;
    } catch (e) {
      return null;
    }
  }

  // bare is where the address that text begins with ends: before the
  // punctuation after it, and before a bracket that is not its own.
  function bare(u) {
    const count = c => u.split(c).length - 1;
    let round = count(')') - count('('), curly = count('}') - count('{'), n = u.length;
    for (; n; n--) {
      const c = u[n - 1];
      if (c === ')' && round > 0) round--;
      else if (c === '}' && curly > 0) curly--;
      else if (!/[?!.,:;*_~'\\…。，、）」』】”’»]/.test(c)) break;
    }
    return n;
  }

  // target reads a link's (address "title") at i.
  function target(s, i) {
    const spaces = j => { while (SPACE.test(s[j] || 'x')) j++; return j; };
    let j = spaces(i + 1), to;
    if (s[j] === '<') {
      const angle = exec(TARGET, s, j);
      if (!angle) return null;
      to = angle[1];
      j += angle[0].length;
    } else {
      let k = j, deep = 0;
      for (; k < s.length && s[k] > ' '; k++) {
        if (s[k] === '\\' && ESCAPABLE.test(s[k + 1] || '')) k++;
        else if (s[k] === '(' && ++deep > 32) return null;
        else if (s[k] === ')' && --deep < 0) break;
      }
      if (deep > 0) return null;
      to = s.slice(j, k);
      j = k;
    }
    let title = '';
    const k = spaces(j), m = k > j && exec(TITLE, s, k);
    if (m) {
      title = m[1] || m[2] || m[3] || '';
      j = k + m[0].length;
    }
    j = spaces(j);
    return s[j] === ')' ? {to: unescape(to), title: unescape(title), end: j + 1} : null;
  }

  // inline draws s, the text of one block, into the element to. With cut, s
  // ends before the text does: a mark its last line leaves open is taken as
  // one that would have closed.
  function inline(s, to, cx, cut) {
    const toks = [], n = s.length, lastLine = s.lastIndexOf('\n');
    // The newest mark that may open or close something, and the newest open
    // bracket, each knowing the one before it; and where the newest link began.
    let i = 0, top = null, bracket = null, linked = -1, runs = null;
    const text = t => toks.push({s: t, text: true});

    while (i < n) {
      let m = exec(PLAIN, s, i);
      if (m) {
        text(m[0]);
        i += m[0].length;
        continue;
      }
      const c = s[i];
      if (c === '\\') {
        const e = s[i + 1] || '';
        if (ESCAPABLE.test(e)) { text(e); i += 2; }
        else { if (e !== '\n') text(c); i++; }
      } else if (c === '`') code();
      else if (c === '*' || c === '_' || c === '~') marks(c);
      else if (c === '[' || (c === '!' && s[i + 1] === '[')) {
        const b = {s: c === '[' ? c : '![', under: top, prev: bracket};
        if (bracket) bracket.nests = true;
        i += b.s.length;
        b.at = i;
        toks.push(b);
        bracket = b;
      } else if (c === ']') link();
      else if (c === '<' && (m = exec(ANGLE, s, i)) && address(m[1])) {
        toks.push({s: m[1], to: address(m[1])});
        i += m[0].length;
      } else if (c === '<' && (m = exec(BR, s, i))) {
        text('\n');
        i += m[0].length;
      } else if (c === '&' && (m = exec(ENTITY, s, i)) && entity(m)) {
        text(entity(m));
        i += m[0].length;
      } else if (c !== ':' || !autolink()) {
        text(c);
        i++;
      }
    }

    // code reads a code span: it ends at the next run of as many backticks.
    function code() {
      let j = i;
      while (s[j] === '`') j++;
      if (!runs) {
        runs = {};
        for (const r of s.matchAll(/`+/g)) (runs[r[0].length] = runs[r[0].length] || {at: [], k: 0}).at.push(r.index);
      }
      const same = runs[j - i] || {at: [], k: 0};
      while (same.at[same.k] < j) same.k++;
      let end = same.at[same.k], t;
      if (end !== undefined) {
        t = s.slice(j, end).replace(/\n[ \t]*/g, ' ');
        if (t[0] === ' ' && t[t.length - 1] === ' ' && t.trim()) t = t.slice(1, -1);
        end += j - i;
      } else if (cut && i > lastLine && j < n) {
        t = s.slice(j);
        end = n;
      } else {
        text(s.slice(i, j));
        i = j;
        return;
      }
      toks.push({code: t});
      i = end;
    }

    // marks reads a run of *, _ or ~, and by what is beside it whether it may
    // open or close something.
    function marks(c) {
      let j = i;
      while (s[j] === c) j++;
      const low = i > 1 && s.charCodeAt(i - 1) >> 10 === 0x37;
      const before = i ? s.slice(low ? i - 2 : i - 1, i) : ' ';
      const after = j < n ? String.fromCodePoint(s.codePointAt(j)) : ' ';
      const sp0 = SPACE.test(before), sp1 = SPACE.test(after), pu0 = PUNCT.test(before), pu1 = PUNCT.test(after);
      const left = !sp1 && (!pu1 || sp0 || pu0), right = !sp0 && (!pu0 || sp1 || pu1);
      const opens = left && (c !== '_' || !right || pu0), closes = right && (c !== '_' || !left || pu1);
      const t = {s: s.slice(i, j), c, n: j - i, w: j - i, at: i, op: [], cl: [], both: opens && closes, opens, closes};
      // The stars of a glob, and the underscores of a file's name in a path or
      // before its extension, are no marks.
      const path = c === '_' ? before === '/' || after === '/' || (after === '.' && /[a-z\d]/i.test(s[j + 1] || '')) :
        before === '/' && (after === '/' || after === '.');
      toks.push(t);
      i = j;
      if ((opens || closes) && !path && (c !== '~' || t.n === 2)) {
        t.prev = top;
        if (top) top.next = t;
        top = t;
      }
    }

    // link reads what follows a "]": an address in parentheses, a label, or
    // nothing, when the text in the brackets is the label.
    function link() {
      const b = bracket, close = i++;
      if (b) bracket = b.prev;
      // A link holds no link; an image's description may.
      let to = !b || (b.s === '[' && linked > b.at) ? null : s[i] === '(' ? target(s, i) : null;
      if (!to && b && !(b.s === '[' && linked > b.at) && cx.refs.size) {
        const m = exec(LABEL, s, i), own = !m || !m[1].trim();
        const key = !own ? label(m[1]) : b.nests || close - b.at > 300 ? '' : label(s.slice(b.at, close));
        const ref = cx.refs.get(key);
        // What a text of many references to one long address comes to is
        // bounded: each is written out in the page.
        if (ref && (cx.room -= ref.to.length) > 0) {
          to = {to: ref.to, title: ref.title, end: i + (m ? m[0].length : 0)};
          cx.used.add(key);
        }
      }
      if (!to) return text(']');
      i = to.end;
      b.link = to;
      toks.push({end: b});
      // Marks in the brackets stay in there.
      match(b.under);
      if (b.s === '[') linked = b.at;
    }

    // autolink reads an address that is just there, from its colon.
    function autolink() {
      const last = toks[toks.length - 1];
      const scheme = last && last.text && /(?:^|[^a-z\d])(https?)$/i.exec(last.s.slice(-6));
      const m = scheme && exec(BARE, s, i);
      if (!m) return false;
      const all = scheme[1] + m[0], u = all.slice(0, bare(all)), to = address(u);
      if (u.length <= scheme[1].length) return false;
      last.s = last.s.slice(0, -scheme[1].length);
      toks.push(to ? {s: u, to} : {s: u, text: true});
      i += u.length - scheme[1].length;
      return true;
    }

    // match pairs the marks above bottom, the innermost first: CommonMark's
    // "process emphasis". floor is, for each kind of closer, the place up to
    // which there is known to be no opener for it, so that none is looked for
    // there again.
    function match(bottom) {
      const floor = {}, base = bottom ? bottom.at : -1;
      let c = top === bottom ? null : top;
      while (c && c.prev !== bottom) c = c.prev;
      while (c) {
        if (!c.closes) { c = c.next; continue; }
        const kind = c.c + (c.both ? 3 : 0) + c.w % 3, low = kind in floor ? floor[kind] : base;
        let o = c.prev;
        for (; o && o.at > low; o = o.prev) {
          if (o.c === c.c && o.opens && (c.c === '~' || !((c.both || o.both) && c.w % 3 && (o.w + c.w) % 3 === 0))) break;
        }
        if (o && o.at > low) {
          const k = c.n > 1 && o.n > 1 ? 2 : 1, el = c.c === '~' ? 'del' : k > 1 ? 'strong' : 'em';
          o.n -= k;
          c.n -= k;
          o.op.push(el);
          c.cl.push(el);
          // What is between them can no longer pair with anything outside.
          o.next = c;
          c.prev = o;
          if (!o.n) drop(o);
          if (!c.n) { const next = c.next; drop(c); c = next; }
        } else {
          const next = c.next;
          floor[kind] = c.at - 1;
          if (!c.opens) drop(c);
          c = next;
        }
      }
      if (bottom === null && cut) unfinished();
      top = bottom;
      if (top) top.next = null;
    }
    function drop(t) {
      if (t.prev) t.prev.next = t.next;
      if (t.next) t.next.prev = t.prev; else top = t.prev;
    }
    // unfinished closes, at the end of a text that was cut, what its last line
    // left open.
    function unfinished() {
      const end = {s: '', n: 0, op: [], cl: []};
      for (let o = top; o && o.at > lastLine; o = o.prev) {
        for (; o.opens && o.n; o.n -= Math.min(o.n, 2)) {
          const el = o.c === '~' ? 'del' : o.n > 1 ? 'strong' : 'em';
          o.op.push(el);
          end.cl.push(el);
        }
      }
      toks.push(end);
    }

    match(null);
    build(toks, to, cx);
  }

  // build makes the elements tokens stand for.
  function build(toks, to, cx) {
    // The elements open, the text not on the page yet, how many links and images
    // are open in one another, and what the outermost of those says so far.
    const up = [to];
    let buf = '', inLink = 0, said = '';
    const cur = () => up[up.length - 1];
    const flush = () => {
      if (!buf) return;
      cur().appendChild(document.createTextNode(buf));
      if (inLink) said += buf;
      buf = '';
    };
    const open = el => { flush(); up.push(up.length > MAX_DEPTH ? cur() : cur().appendChild(el)); };
    const shut = () => { flush(); return up.pop(); };
    for (const t of toks) {
      if (t.cl) {
        t.cl.forEach(shut);
        buf += t.s.slice(0, t.n);
        for (let k = t.op.length; k--;) open(mk(t.op[k]));
      } else if (t.code !== undefined) {
        open(mk('code'));
        buf = t.code;
        shut();
      } else if (t.link) {
        // An image, and a link that cannot be followed, are drawn all the same.
        t.a = inLink ? null : address(t.link.to);
        open(t.a ? anchor(t.a, t.link.title, cx) : mk('span'));
        if (t.s === '![') buf = '🖼 ';
        flush();
        if (!inLink++) said = '';
        t.from = said.length;
      } else if (t.end) {
        const {a, link, from} = t.end;
        flush();
        if (said.length === from) buf = link.to;
        shut();
        if (--inLink) continue;
        // Where it goes, if its text says otherwise or it cannot be followed.
        const shown = said.trim(), m = /^(?:https?:\/\/|www\.)[^\s/?#]+/i.exec(shown);
        const claim = m && address(m[0].replace(/^www\./i, 'https://www.'));
        const note = !a ? link.to + (link.title ? ' "' + link.title + '"' : '') : claim && claim.host !== a.host ? a.host : '';
        if (note && note !== shown) {
          open(mk('span', 'md-to'));
          buf = ' (' + note + ')';
          shut();
        }
      } else if (t.to && !inLink) {
        open(anchor(t.to, '', cx));
        buf = t.s;
        shut();
      } else buf += t.s;
    }
    flush();
  }

  function anchor(a, title, cx) {
    if (!cx.links) return mk('span');
    const el = mk('a');
    el.href = a.href;
    el.target = '_blank';
    el.rel = 'noopener noreferrer';
    el.title = (title ? title + '\n' : '') + a.href;
    return el;
  }

  function mk(tag, cls) {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    return el;
  }

  // ── drawing ───────────────────────────────────────────────────────────────

  // draw puts the blocks of b into the element to. In a list whose items are
  // not set apart by blank lines, tight, an item's text is no paragraph.
  function draw(b, to, cx, tight) {
    const into = (tag, cls) => to.appendChild(mk(tag, cls));
    for (const k of b.kids) {
      const body = k.l && k.t !== 'code' ? k.l.join('\n').trimEnd() : '';
      switch (k.t) {
        case 'p':
          inline(body, tight ? to : into('p'), cx, k === cx.last);
          break;
        case 'h':
          // Under the page's own headings, which end at h3.
          inline(body, into('h' + Math.min(6, k.n + 3), 'md-h' + k.n), cx, k === cx.last);
          break;
        case 'code': {
          const pre = into('pre');
          if (k.info) pre.title = k.info;
          pre.appendChild(mk('code')).textContent = k.l.join('\n');
          break;
        }
        case 'hr':
          into('hr');
          break;
        case 'quote':
          draw(k, into('blockquote'), cx);
          break;
        case 'list': {
          const list = into(k.n === undefined ? 'ul' : 'ol');
          if (k.n > 1 || k.n === 0) list.start = k.n;
          let n = k.n;
          for (const it of k.kids) {
            const li = list.appendChild(mk('li')), first = it.kids[0];
            // Numbers that skip are the list's own; "1." every time is a way to
            // have them counted.
            if (it.n > n) li.value = n = it.n;
            n++;
            const box = first && first.t === 'p' && /^\[([ xX])\][ \t]+(?=\S)/.exec(first.l[0]);
            if (box) {
              first.l[0] = first.l[0].slice(box[0].length);
              li.className = 'md-task';
              const tick = li.appendChild(mk('span', 'md-box'));
              tick.setAttribute('role', 'img');
              tick.setAttribute('aria-label', box[1] === ' ' ? 'to do' : 'done');
              tick.textContent = box[1] === ' ' ? '☐' : '☑';
            }
            draw(it, li, cx, !k.loose);
          }
          break;
        }
        case 'table': {
          const t = into('div', 'md-table').appendChild(mk('table'));
          // On a phone a figure stays on its line and a sentence gets some
          // width, and the table scrolls for what that comes to.
          const cols = (r, tag, tr, last) => r.forEach((c, i) => {
            const cell = tr.appendChild(mk(tag, c.length < 16 ? 'md-short' : c.length > 24 ? 'md-long' : ''));
            if (k.align[i]) cell.style.textAlign = ['', 'left', 'right', 'center'][k.align[i]];
            inline(c, cell, cx, last && i === r.length - 1);
          });
          cols(k.head, 'th', t.appendChild(mk('thead')).appendChild(mk('tr')), k === cx.last && !k.l.length);
          const rows = k.l.length && t.appendChild(mk('tbody'));
          k.l.forEach((l, i) => cols(row(l, k.align.length), 'td', rows.appendChild(mk('tr')), k === cx.last && i === k.l.length - 1));
          break;
        }
        case 'def': {
          // Shown unless something referred to it: it would be lost.
          const p = into('p');
          cx.defs.push({p, key: k.key});
          inline(body, p, Object.assign({}, cx, {refs: new Map()}));
          break;
        }
      }
    }
  }

  // FRONT is the metadata a file may begin with, between two lines of dashes: as
  // Markdown, a heading made of all of it.
  const FRONT = /^---\n((?:(?:[\w-]+:|[ \t]|- |#).*\n){1,60})---(?:\n|$)/;

  // cutShort finds the block a text that was cut ends in, whose open marks are
  // closed as it is drawn. A table cut before its first row, in its header or in
  // the line under it, is no table yet, and is made one here.
  function cutShort(doc, cx) {
    let b = doc;
    while (b.kids && b.kids.length) b = b.kids[b.kids.length - 1];
    cx.last = b;
    if (b.t !== 'p') return;
    const l = b.l, under = l.length > 1 && l[l.length - 2].includes('|') && /^\|?[ \t]*:?-[-:| \t]*(?:\.\.\.|…)?$/.test(l[l.length - 1]);
    const head = l[l.length - (under ? 2 : 1)];
    if (!under && !/^\|.*\|/.test(head)) return;
    b.l = l.slice(0, under ? -2 : -1);
    if (!b.l.length) b.up.kids.pop();
    b.up.kids.push(cx.last = {t: 'table', align: [], head: cells(head), l: []});
    if (under && /(?:\.\.\.|…)$/.test(l[l.length - 1])) b.up.kids.push({t: 'p', l: ['…']});
  }

  // render is text as a fragment of elements. opts.cut says that the text goes
  // on after its end, and opts.links: false that a link is only its text.
  function render(text, opts) {
    text = text.replace(/\r\n?/g, '\n');
    // Cut in the middle of a character, a text ends in what is left of it.
    if (opts && opts.cut) text = text.replace(/\ufffd{1,3}(?=(?:\.\.\.|…)$)/, '');
    const front = FRONT.exec(text);
    if (front) text = '```\n' + front[1] + '```\n' + text.slice(front[0].length);
    const refs = new Map(), doc = parse(text.replace(/\n$/, ''), refs);
    const cx = {refs, used: new Set(), defs: [], room: Math.max(100000, text.length), links: !(opts && opts.links === false)};
    if (opts && opts.cut) cutShort(doc, cx);
    const out = document.createDocumentFragment();
    draw(doc, out, cx);
    cx.defs.forEach(d => { if (cx.used.has(d.key)) d.p.remove(); });
    return out;
  }

  // ── the page ──────────────────────────────────────────────────────────────

  window.cloopMarkdownPanel = function () {
    // Whether this browser shows the text as it was written: the reader's
    // choice, for every text, kept from one visit to the next.
    const KEY = 'cloop_plain_text';
    let plain = false;
    try { plain = localStorage.getItem(KEY) === '1'; } catch (e) { /* no storage: formatted */ }
    // What each element was given to show, and how it shows it now.
    const texts = new WeakMap();

    styles();

    // into draws text into el, whatever it held.
    function into(el, text, opts) {
      text = String(text);
      texts.set(el, {text, opts});
      el.dataset.md = '';
      paint(el);
    }

    // paint draws el's text, or shows it as it is where that is asked for, and
    // where drawing fails: a mistake above must not cost anybody the text.
    function paint(el) {
      const {text, opts} = texts.get(el);
      let drawn = null;
      try {
        if (!plain && text.length <= MAX_TEXT) drawn = render(text, opts);
      } catch (e) {
        console.warn('cloop: markdown', e);
      }
      el.classList.toggle('md', !!drawn);
      el.textContent = drawn ? '' : text;
      if (drawn) el.appendChild(drawn);
    }

    // line is text, all of it on one line, without its marks.
    function line(text) {
      const el = mk('div');
      inline(text.replace(/^(?:#{1,6}|[-+*>]|\d{1,9}[.)]) +/, ''), el, {refs: new Map(), links: false}, true);
      return el.textContent;
    }

    // show draws the elements els, each of which holds its text as text, and
    // offers the switch beside them. One already drawn is left alone.
    function show(els) {
      for (const el of els) {
        if (texts.has(el)) continue;
        const text = el.textContent;
        // The hub keeps the first 500 bytes of a task's result, and "..." after
        // them.
        into(el, text, {cut: text.length > 120 && text.endsWith('...')});
      }
      control(document.querySelector('#td-modal .td-header'), document.querySelector('#td-modal .td-close'));
      const steps = document.getElementById('stepList');
      control(steps && steps.parentNode.querySelector('.section-title'));
    }

    // control puts the switch into box, before the element next. The stylesheet
    // shows it only while there is a text for it to change.
    function control(box, next) {
      if (!box || box.querySelector('.md-plain')) return;
      const b = mk('button', 'btn md-plain');
      b.type = 'button';
      b.textContent = 'Plain text';
      b.title = 'Show what agents wrote as they wrote it, Markdown marks and all';
      b.setAttribute('aria-pressed', String(plain));
      b.onclick = () => {
        plain = !plain;
        try { plain ? localStorage.setItem(KEY, '1') : localStorage.removeItem(KEY); } catch (e) { /* for this page only */ }
        document.querySelectorAll('.md-plain').forEach(x => x.setAttribute('aria-pressed', String(plain)));
        document.querySelectorAll('[data-md]').forEach(el => { if (texts.has(el)) paint(el); });
      };
      box.insertBefore(b, next || null);
    }

    // Colors that hold on every surface these texts are drawn on, light, dark or
    // the terminal's: neutrals that are half transparent.
    function styles() {
      if (document.getElementById('mdStyle')) return;
      const st = mk('style');
      st.id = 'mdStyle';
      st.textContent =
        '.md{white-space:pre-wrap;overflow-wrap:anywhere;word-break:normal;tab-size:4;' +
          'font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;font-size:13px;line-height:1.55}' +
        '.md p,.md ul,.md ol,.md pre,.md blockquote,.md .md-table{margin:0 0 9px}' +
        '.md>:last-child,.md li>:last-child,.md blockquote>:last-child{margin-bottom:0}' +
        '.md :is(h4,h5,h6){margin:14px 0 6px;font-weight:600;line-height:1.35;font-size:1em}' +
        '.md .md-h1{font-size:1.3em}.md .md-h2{font-size:1.18em}.md .md-h3{font-size:1.07em}' +
        '.md>:first-child{margin-top:0}' +
        '.md :is(ul,ol){padding-left:1.7em}' +
        '.md li{margin:2px 0}.md li>:is(ul,ol){margin:2px 0}.md li>:is(pre,.md-table,blockquote){margin-top:5px}' +
        '.md .md-task{list-style:none}.md .md-box{margin-left:-1.45em;display:inline-block;width:1.45em}.md .md-box+p{display:inline}' +
        '.md :is(code,pre){font-family:ui-monospace,"SF Mono",Consolas,Menlo,monospace}' +
        '.md code{font-size:.92em;background:rgba(127,127,127,.17);border-radius:4px;padding:1px 4px}' +
        '.md pre{white-space:pre;overflow-x:auto;background:rgba(127,127,127,.11);border:1px solid rgba(127,127,127,.25);' +
          'border-radius:6px;padding:8px 10px;line-height:1.45}' +
        '.md pre code{background:none;padding:0}' +
        '.md blockquote{border-left:3px solid rgba(127,127,127,.45);padding-left:10px;opacity:.85}' +
        '.md hr{border:0;border-top:1px solid rgba(127,127,127,.35);margin:12px 0}' +
        '.md .md-table{overflow-x:auto}.md table{border-collapse:collapse}' +
        '.md :is(th,td){border:1px solid rgba(127,127,127,.35);padding:3px 9px;text-align:left;vertical-align:top;' +
          'overflow-wrap:break-word;min-width:3em}' +
        '.md th{font-weight:600;background:rgba(127,127,127,.11)}.md .md-short{white-space:pre}.md .md-long{min-width:13em}' +
        '.md a{color:var(--accent,#58a6ff);text-decoration:underline;text-underline-offset:2px}' +
        '.md .md-to{opacity:.7}.td-anno .md{font-size:12px}' +
        // A step's output is a terminal's; formatted, it is a page of the dashboard's.
        '.step-output.md{background:var(--bg);color:var(--text)}' +
        '.md-plain{padding:3px 9px;font-size:11px;font-weight:400;text-transform:none;letter-spacing:0;white-space:nowrap;flex-shrink:0}' +
        '.md-plain[aria-pressed="true"]{color:var(--accent);border-color:var(--accent)}' +
        '.td-header .md-plain{margin:0 10px 0 auto}.section-title .md-plain{float:right}' +
        '#td-modal:not(:has([data-md])) .md-plain,.section:not(:has(.expanded [data-md])) .md-plain{display:none}';
      document.head.appendChild(st);
    }

    return {show, into, line};
  };
})();
