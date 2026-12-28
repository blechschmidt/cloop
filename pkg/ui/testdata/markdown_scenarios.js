// markdown_scenarios.js — runs assets/js/deferred/markdown.js, which draws what
// agents write (Task 20560), on the least DOM it needs, and reports what it
// drew. markdown_test.go judges it.
//
//   * cases   — draws each {md, opts} of a JSON list on stdin and answers with
//               its elements, serialised. Every one is also held to the rules
//               below.
//   * hostile — draws texts made to run code, to load something or to hang a
//               parser, and random ones, and reports each that broke a rule or
//               took more time than in proportion to its length.
//   * spec    — draws the examples of the CommonMark specification, and reports
//               the numbers of those drawn differently from it.
//
// The DOM refuses what would make markup of text or load something: innerHTML
// and its like, a src, a handler. A tree is judged by what is in it:
// elements of a fixed set, attributes of a fixed set with values this script
// could have made, and links to http, https and mail only.
//
// Usage: node markdown_scenarios.js <markdown.js> cases < cases.json
//        node markdown_scenarios.js <markdown.js> hostile
//        node markdown_scenarios.js <markdown.js> spec <spec.json>
// Prints one JSON document on stdout.

'use strict';

const fs = require('fs');

// ── the DOM ─────────────────────────────────────────────────────────────────

class Node {
  constructor() { this.parentNode = null; }
  remove() {
    const p = this.parentNode;
    if (p) p.childNodes.splice(p.childNodes.indexOf(this), 1);
    this.parentNode = null;
  }
}

class Text extends Node {
  constructor(s) { super(); this.data = String(s); }
}

class Element extends Node {
  constructor(tag) {
    super();
    this.tag = tag;
    this.childNodes = [];
    this.attrs = {};
    this.dataset = {};
    this.style = {};
    this.classList = {toggle() {}};
  }
  appendChild(c) {
    if (c.tag === '#fragment') {
      for (const k of c.childNodes.splice(0)) this.appendChild(k);
      return c;
    }
    c.parentNode = this;
    this.childNodes.push(c);
    return c;
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  get textContent() { return textOf(this); }
  set textContent(s) { this.childNodes = s === '' ? [] : [new Text(s)]; }
}
// The properties markdown.js sets, kept as the attributes they are.
for (const [prop, attr] of [['className', 'class'], ['href', 'href'], ['target', 'target'], ['rel', 'rel'], ['title', 'title'],
  ['start', 'start'], ['value', 'value'], ['id', 'id']]) {
  Object.defineProperty(Element.prototype, prop, {
    get() { return this.attrs[attr] || ''; },
    set(v) { this.attrs[attr] = String(v); },
  });
}
for (const prop of ['innerHTML', 'outerHTML', 'srcdoc', 'src', 'srcset', 'onclick', 'onerror', 'onload']) {
  Object.defineProperty(Element.prototype, prop, {set() { throw new Error('markdown.js sets ' + prop); }});
}

// Iterative: these trees are drawn from texts made to be deep.
function* walk(root) {
  const todo = [[root, 0]];
  while (todo.length) {
    const [n, d] = todo.pop();
    yield [n, d];
    if (n.childNodes) for (let i = n.childNodes.length; i--;) todo.push([n.childNodes[i], d + 1]);
  }
}
function textOf(root) {
  const out = [];
  for (const [n] of walk(root)) if (n.data !== undefined) out.push(n.data);
  return out.join('');
}

globalThis.window = globalThis;
globalThis.localStorage = {getItem: () => null, setItem() {}, removeItem() {}};
globalThis.document = {
  createElement: tag => new Element(tag),
  createTextNode: s => new Text(s),
  createDocumentFragment: () => new Element('#fragment'),
  getElementById: () => null, querySelector: () => null, querySelectorAll: () => [],
  head: new Element('head'),
};

// A text that cannot be drawn is shown as it is, and said to be: here, that is
// a failure.
console.warn = (...what) => { throw new Error('not drawn: ' + what.map(w => (w && w.stack) || w).join(' ')); };

require(process.argv[2]);
const md = window.cloopMarkdownPanel();

function draw(text, opts) {
  const el = new Element('root');
  md.into(el, text, opts);
  return el;
}

// ── serialising ─────────────────────────────────────────────────────────────

const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

// A link's target, rel and the address in its tooltip are the same for all of
// them: checked by rules(), and left out here. So is how wide a cell may get.
function html(n) {
  if (n.data !== undefined) return esc(n.data);
  let at = '';
  for (const k of ['class', 'href', 'title', 'start', 'value', 'aria-label']) {
    let v = n.attrs[k];
    if (k === 'title' && n.tag === 'a') v = (v || '').split('\n').slice(0, -1).join('\n');
    if (v === 'md-short' || v === 'md-long') continue;
    if (v) at += ' ' + k + '="' + esc(v) + '"';
  }
  if (n.style.textAlign) at += ' align="' + n.style.textAlign + '"';
  const inner = n.childNodes.map(html).join('');
  return n.tag === 'root' ? inner : '<' + n.tag + at + '>' + (n.tag === 'hr' ? '' : inner + '</' + n.tag + '>');
}

// ── the rules ───────────────────────────────────────────────────────────────

const TAGS = new Set(['p', 'h4', 'h5', 'h6', 'ul', 'ol', 'li', 'pre', 'code', 'blockquote', 'hr', 'table', 'thead', 'tbody', 'tr',
  'th', 'td', 'div', 'span', 'a', 'strong', 'em', 'del']);
const CLASSES = new Set(['md-h1', 'md-h2', 'md-h3', 'md-h4', 'md-h5', 'md-h6', 'md-table', 'md-short', 'md-long', 'md-task', 'md-box', 'md-to']);
const ATTRS = {
  class: (v, n) => CLASSES.has(v),
  href: (v, n) => n.tag === 'a' && /^(?:https?:\/\/|mailto:)/.test(v) && !/^https?:\/\/[^/]*@/.test(v),
  target: (v, n) => n.tag === 'a' && v === '_blank',
  rel: (v, n) => n.tag === 'a' && v === 'noopener noreferrer',
  title: (v, n) => n.tag === 'pre' || (n.tag === 'a' && v.split('\n').pop() === n.attrs.href),
  start: (v, n) => n.tag === 'ol' && /^\d{1,9}$/.test(v),
  value: (v, n) => n.tag === 'li' && /^\d{1,9}$/.test(v),
  role: (v, n) => n.attrs.class === 'md-box' && v === 'img',
  'aria-label': (v, n) => n.attrs.class === 'md-box' && (v === 'done' || v === 'to do'),
};

// rules is what is wrong with a tree, or ''.
function rules(root) {
  for (const [n, d] of walk(root)) {
    if (d > 45) return 'nested ' + d + ' deep';
    if (n.data !== undefined || n === root) continue;
    if (!TAGS.has(n.tag)) return 'an element <' + n.tag + '>';
    for (const [k, v] of Object.entries(n.attrs)) if (!ATTRS[k] || !ATTRS[k](v, n)) return '<' + n.tag + ' ' + k + '=' + JSON.stringify(v) + '>';
    if (n.tag === 'a') {
      if (!n.attrs.href || !n.attrs.rel || !n.attrs.target) return 'a link without ' + JSON.stringify(n.attrs);
      for (const [c] of walk(n)) if (c !== n && c.tag === 'a') return 'a link in a link';
    }
    for (const k of Object.keys(n.style)) if (k !== 'textAlign') return 'a style ' + k;
    if (Object.keys(n.dataset).length) return 'a data attribute on <' + n.tag + '>';
  }
  return '';
}

// ── hostile texts ───────────────────────────────────────────────────────────

const RUN = `window.__pwned=1`;
const attacks = [
  `<script>${RUN}</script>`, `<img src=x onerror="${RUN}">`, `<svg onload=${RUN}>`, `<a href="javascript:${RUN}">x</a>`,
  `<button data-action="removeTask" data-arg="1">x</button>`, `<iframe srcdoc="<script>${RUN}</script>">`, `<style>*{display:none}</style>`,
  `[x](javascript:${RUN})`, `[x](JaVaScRiPt:${RUN})`, `[x](java\tscript:${RUN})`, `[x](java&#10;script:${RUN})`, `[x](&#106;avascript:${RUN})`,
  `[x](\\javascript:${RUN})`, `[x]( javascript:${RUN})`, `[x](<javascript:${RUN}>)`, `[x](\u0001javascript:${RUN})`, `[x](vbscript:${RUN})`,
  `[x](data:text/html,<script>${RUN}</script>)`, `[x](blob:https://e.x/1)`, `[x](file:///etc/passwd)`, `[x](//evil.example/x)`, `[x](/api/tasks)`,
  `[x](https://hub.example@evil.example/)`, `[x](http://a:b@evil.example/)`,
  `[x](https://e.x/" onmouseover="${RUN})`, `[x](https://e.x/ "t" onmouseover="${RUN}")`, `[x](https://e.x/ '"><img src=x onerror=${RUN}>')`,
  `![x](https://evil.example/log?q=secret)`, `![x](x" onerror="${RUN})`, `![x](javascript:${RUN})`, `![x](data:image/svg+xml,<svg onload=${RUN}>)`,
  `[![x](https://evil.example/a)](javascript:${RUN})`, `[![x](https://evil.example/a)](https://e.x/) [[x](https://e.x/)](https://e.x/)`, `<javascript:${RUN}>`, `<https://e.x/"onmouseover="${RUN}>`, `https://e.x/"onmouseover="${RUN}`,
  `[x][y]\n\n[y]: javascript:${RUN}`, `[x][y]\n\n[y]: https://e.x/" "onmouseover=${RUN}"`, `[x]: https://e.x/<img/onerror=${RUN}>\n\n[x]`,
  `| <img src=x onerror=${RUN}> | b |\n|---|:-:|\n| <b>c</b> | [x](javascript:${RUN}) |`, `- [x] <input onfocus=${RUN} autofocus>`, `# <h1 onclick=${RUN}>`,
  '```"><img src=x onerror=' + RUN + '>\n<b>\n```', '`<img src=x onerror=' + RUN + '>`', `&lt;img src=x onerror=${RUN}&gt;`, `&#60;script&#62;${RUN}`,
  `[__proto__]: https://e.x/\n\n[constructor] [__proto__] [toString] &constructor; &__proto__;`, `[ ]: https://evil.example/\n\n[[a] b] [c]`, `**<b onclick=${RUN}>**`, `\u202ehttps://e.x/\u202c`,
];

// Each as long as the most a hub sends of an output, and made to be slow for a
// parser that looks for the end of something from every place it could start.
function slow(size) {
  const fill = s => s.repeat(Math.ceil(size / s.length)).slice(0, size);
  const grow = f => { let s = ''; for (let i = 0; s.length < size; i++) s += f(i); return s; };
  const half = s => fill(s).slice(0, size / 2);
  return {
    'open brackets': fill('['), 'close brackets': fill(']'), 'nested brackets': half('[') + half(']'), 'bracket pairs': fill('[a]'),
    'links': fill('[a](b)'), 'unclosed links': fill('[a](b'), 'unclosed angle links': fill('[a](<b'), 'unclosed titles': fill('[a](b "'),
    'unclosed bracket titles': fill('[a](b (c '), 'open images, links': half('![') + half('[a](b)'), 'open brackets, links': half('[') + half('[a](b)'),
    'images in images': half('![') + half('](b)'), 'stars': fill('*'), 'pairs in words': fill('a**b'), 'openers': fill('*a '), 'closers': fill('a* '),
    'openers, links': half('*a ') + half('[x](y)'), 'openers of all kinds': fill('*a _b **c __d ~~e '), 'closers of another kind': fill('*a_ '), 'nested marks': half('*a **b ') + half(' b** a*'),
    'backticks growing': grow(i => 'e' + '`'.repeat(i + 1)), 'backticks': fill('```'), 'code spans': fill('`a` '), 'code spans of two kinds': fill('`a``b` '), 'quotes in a line': fill('>'), 'quotes by line': fill('>'.repeat(200) + 'a\n'),
    'lists in a line': fill('- '), 'lists by line': grow(i => ' '.repeat(2 * i) + '- a\n'), 'numbers in a line': fill('1. '), 'spaces': fill(' ') + 'x',
    'heading, spaces': '# a' + fill(' ') + 'b', 'heading, hashes': '# ' + fill('#') + 'b', 'tabs in a list': '- ' + fill('\t') + 'x', 'rules': fill('* ') + 'x',
    'blank items': fill('-\n\n'), 'lines': fill('a\n'), 'delimiter rows': fill('|-|\n'), 'a wide table': half('|a') + '\n' + half('|-') + '\n|b|\n|b|\n',
    'a wide table, short rows': '|' + fill('a|').slice(0, size / 4) + '\n|' + fill('-|').slice(0, size / 4) + '\n' + half('|\n'),
    'headers that match nothing': fill('a|b\n|-|-|-|\n'), 'fences': fill('```\n'), 'definitions': grow(i => '[a' + i + ']: https://e.x/' + i + '\n'),
    'one long definition, used often': '[a]: https://e.x/' + fill('u').slice(0, size / 4) + '\n\n' + half('[a] '), 'addresses': fill('https://e.x/a '),
    'an address of brackets': 'https://e.x/' + fill(')'), 'schemes': fill('https://'), 'schemes cut short': fill('https://…*'), 'angle schemes': fill('<https://'),
    'ampersands': fill('&#1'), 'backslashes': fill('\\'), 'metadata': '---\n' + fill('a: b\n'), 'lazy lines': '> a\n' + fill('b\n'), 'surrogates': fill('😀*😀'),
  };
}

// random draws texts put together from pieces of Markdown around words of
// their own, and says of each which word is on the page no longer.
function random(count) {
  let a = 20560;
  const rnd = n => { // mulberry32
    a = a + 0x6D2B79F5 | 0;
    let t = Math.imul(a ^ a >>> 15, 1 | a);
    t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
    return Math.floor(((t ^ t >>> 14) >>> 0) / 4294967296 * n);
  };
  const bits = ['*', '**', '***', '_', '__', '~~', '`', '``', '\n```\n', '\n~~~ ', '\n', '\n', '\n\n', '\n- ', '\n  - ', '\n1. ', '\n7) ', '\n> ', '\n>> ', '\n# ', '\n### ',
    '\n    ', '\n\t', '  \n', '\\\n', '\\', ' | ', '|', '\n| a | b |\n|---|:-:|\n| ', '\n---\n', '\n===\n', '[', '](https://e.x/', '](x ', '](<', '>)', ' "', '")', ')', ']', '![', '][', ']: ',
    '<', '>', '<b>', '</b>', '<br>', '<img src=x onerror=', '<https://e.x/', 'https://e.x/', 'javascript:', '&lt;', '&#60;', '&', '- [x] ', '- [ ] ', ' ', ' ', '.', ',', '!', '…', '\u00a0', '😀'];
  const out = {drawn: 0, broken: [], lost: []};
  for (let i = 0; i < count; i++) {
    let s = '';
    const words = [];
    for (let k = 2 + rnd(14); k--;) {
      s += bits[rnd(bits.length)];
      if (rnd(3)) { const w = 'w' + i + 'x' + words.length; words.push(w); s += w; }
    }
    const links = !!rnd(4), root = draw(s, {cut: !rnd(4), links});
    out.drawn++;
    const bad = rules(root);
    if (bad && out.broken.length < 5) out.broken.push(bad + ' from ' + JSON.stringify(s));
    let all = textOf(root);
    for (const [n] of walk(root)) if (n.attrs) all += ' ' + (n.attrs.title || '') + ' ' + (n.attrs.href || '');
    const gone = words.filter(w => !all.includes(w));
    // Without links an address is not shown, and a label, which is what one is
    // looked up by, says nothing.
    if (links && gone.length && !/\]\[|\]: /.test(s) && out.lost.length < 5) out.lost.push(gone.join(' ') + ' of ' + JSON.stringify(s) + ' drawn as ' + html(root));
  }
  return out;
}

// ── the specification ───────────────────────────────────────────────────────

// spec compares after putting both in the same words: what is ours by design
// (headings start at h4, links open elsewhere, a language is a tooltip, an
// image is a link) and what HTML does not show (white space beside a block) is
// taken out. The specification's links go to places on the page's own site,
// which ours never do, so they are given a site first, on both sides: how links
// are read is most of what there is to compare.
function spec(file) {
  const site = 'https://e.x/';
  const mdLinks = s => s.replace(/(\]\(\s*<?|\]:\s*<?)(?=[/\w.])(?!\w+:)/g, '$1' + site);
  const htmlLinks = s => s.replace(/(<(?:a href|img src)=")(?!\w+:|["#])/g, '$1' + site);
  const block = '(?:p|ul|ol|li|blockquote|pre|hr|h[1-6]?|div)';
  const tidy = h => h.replace(new RegExp('\\s*(</?' + block + '\\b[^>]*>)\\s*', 'g'), '$1').replace(/<br \/>\n?/g, '\n')
    .replace(/[ \t]*\n[ \t]*/g, '\n').replace(/<hr \/>/g, '<hr>').replace(/ class="language-[^"]*"/g, '').replace(/&quot;/g, '"').replace(/\s+(<\/code>)/g, '$1');
  const whole = u => { try { return new URL(u.replace(/&amp;/g, '&')).href.replace(/&/g, '&amp;'); } catch (e) { return u; } };
  const theirs = h => tidy(h).replace(/<\/h[1-6]>/g, '</h>').replace(/(href|src)="([^"]*)"/g, (_, at, u) => at + '="' + whole(u) + '"');
  const ours = h => tidy(tidy(h).replace(/<(\/?)h[4-6](?: class="md-h(\d)")?>/g, (_, end, n) => end ? '</h>' : '<h' + n + '>').replace(/<pre title="[^"]*">/g, '<pre>')
    .replace(/<a href="([^"]*)"([^>]*)>🖼 ([^<]*)<\/a>/g, (_, to, title, alt) => '<img src="' + to + '" alt="' + alt + '"' + title + ' />'));
  const list = JSON.parse(fs.readFileSync(file, 'utf8'));
  const differ = list.filter(t => ours(html(draw(mdLinks(t.markdown)))) !== theirs(htmlLinks(t.html)));
  return {examples: list.length, differ: differ.map(t => t.example)};
}

// ── ─────────────────────────────────────────────────────────────────────────

const mode = process.argv[3];
let out;
if (mode === 'cases') {
  out = JSON.parse(fs.readFileSync(0, 'utf8')).map(c => {
    const root = draw(c.md, c.opts || undefined);
    return {html: html(root), broken: rules(root), line: md.line(c.md)};
  });
} else if (mode === 'hostile') {
  out = {attacks: [], slow: [], tried: attacks.length};
  for (const s of attacks) {
    for (const text of [s, 'x ' + s + ' y', '- ' + s, '> ' + s, '**' + s + '**']) {
      const root = draw(text), bad = rules(root);
      if (bad) out.attacks.push(bad + ' from ' + JSON.stringify(text));
    }
  }
  // Each is drawn at its length and at a quarter of it. Four times the text is
  // four times the work, and sixteen times where something is looked for from
  // every place in it, however fast the machine is. A pause of the machine's own
  // can look like that once: what does is measured again, and its best counts.
  const whole = slow(256 * 1024), quarter = slow(64 * 1024);
  const time = text => { const t0 = process.hrtime.bigint(); draw(text, {cut: true}); return Number(process.hrtime.bigint() - t0) / 1e6; };
  out.timed = Object.keys(whole).length;
  for (const [name, text] of Object.entries(whole)) {
    let few = time(quarter[name]), ms = time(text);
    const steep = () => ms > 1000 && ms > 9 * few;
    for (let i = 0; i < 2 && steep(); i++) { few = Math.min(few, time(quarter[name])); ms = Math.min(ms, time(text)); }
    const root = draw(text, {cut: true});
    let attrs = 0;
    for (const [n] of walk(root)) if (n.attrs) for (const v of Object.values(n.attrs)) attrs += v.length;
    out.slow.push({name, ms: Math.round(ms), broken: steep() ? Math.round(ms) + ' ms for 256 KB and ' + Math.round(few) + ' ms for 64 KB' :
      rules(root) || (attrs > 6 * text.length ? 'attributes of ' + attrs + ' characters' : '')});
  }
  out.random = random(20000);
} else if (mode === 'spec') out = spec(process.argv[4]);
process.stdout.write(JSON.stringify(out));
