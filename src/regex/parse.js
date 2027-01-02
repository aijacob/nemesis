// Reads a regular expression into a tree. One reader for the backtracking engines of JavaScript, Python, Java, Kotlin,
// PHP, Ruby and .NET: their differences do not matter for how much work a pattern takes. Anything it does not
// understand throws, and the caller leaves that pattern alone.

const MAX_CP = 0x10ffff;
const DIGIT = [[48, 57]];
const WORD = [[48, 57], [65, 90], [95, 95], [97, 122]];
const SPACE = [[9, 13], [32, 32], [160, 160], [0x1680, 0x1680], [0x2000, 0x200a], [0x2028, 0x2029], [0x202f, 0x202f], [0x205f, 0x205f], [0x3000, 0x3000], [0xfeff, 0xfeff]];
const LINE_END = [[10, 10], [13, 13], [0x2028, 0x2029]];
const LETTER = [[65, 90], [97, 122], [0xc0, 0x24f], [0x370, 0x1fff], [0x3040, 0xd7a3]];

export function invert(set) {
  const out = [];
  let from = 0;
  for (const [a, b] of [...set].sort((x, y) => x[0] - y[0])) {
    if (a > from) out.push([from, a - 1]);
    from = Math.max(from, b + 1);
  }
  if (from <= MAX_CP) out.push([from, MAX_CP]);
  return out;
}

const chars = (set) => ({ t: 'char', set });
const one = (cp) => chars([[cp, cp]]);
const EMPTY = { t: 'cat', list: [] };
const ESCAPED = { n: 10, r: 13, t: 9, f: 12, v: 11, a: 7, e: 27 };
const CLASSES = { d: DIGIT, w: WORD, s: SPACE, h: [[9, 9], [32, 32], [160, 160]] };
const MAX_LENGTH = 5000;
const MAX_DEPTH = 200;

export function parseRegex(source, flags = '', { js = false } = {}) {
  if (source.length > MAX_LENGTH) throw new Error('too long');
  if (js && flags.includes('v')) throw new Error('set notation');
  const s = Array.from(source);
  const opt = { i: flags.includes('i'), m: flags.includes('m'), s: flags.includes('s'), x: !js && flags.includes('x') };
  let i = 0;
  let depth = 0;
  let groups = 0;
  const names = new Map();
  const at = (text) => s.slice(i, i + text.length).join('') === text;
  const eat = (text) => at(text) && ((i += text.length), true);
  const until = (end) => {
    const from = i;
    while (i < s.length && s[i] !== end) i++;
    if (i >= s.length) throw new Error('unfinished');
    return s.slice(from, i++).join('');
  };
  const fold = (set) => {
    if (!opt.i) return set;
    const extra = [];
    for (const [a, b] of set) {
      if (a <= 90 && b >= 65) extra.push([Math.max(a, 65) + 32, Math.min(b, 90) + 32]);
      if (a <= 122 && b >= 97) extra.push([Math.max(a, 97) - 32, Math.min(b, 122) - 32]);
    }
    return extra.length ? [...set, ...extra] : set;
  };
  const hex = (n) => {
    const h = s.slice(i, i + n).join('');
    if (!/^[0-9a-f]+$/i.test(h) || h.length !== n) return null;
    i += n;
    return parseInt(h, 16);
  };

  // The part after a backslash that stands for one character or a set of them. Null when it is something else.
  function escape(inClass) {
    const c = s[i++];
    if (c === undefined) throw new Error('ends with a backslash');
    const low = c.toLowerCase();
    if (CLASSES[low] && (low !== 'h' || !js)) return c === low ? CLASSES[low] : invert(CLASSES[low]);
    if (ESCAPED[c] !== undefined && !(js && (c === 'a' || c === 'e'))) return [[ESCAPED[c], ESCAPED[c]]];
    if (c === 'x' || c === 'u') {
      let cp = null;
      if (eat('{')) cp = parseInt(until('}'), 16);
      else cp = hex(c === 'x' ? 2 : 4);
      return cp === null || Number.isNaN(cp) ? [[c.codePointAt(0), c.codePointAt(0)]] : [[cp, cp]];
    }
    if (c === 'c' && /[a-z]/i.test(s[i] || '')) return [[s[i].charCodeAt(0) & 31, s[i++].charCodeAt(0) & 31]];
    if (low === 'p' && (s[i] === '{' || !js)) {
      const name = eat('{') ? until('}') : s[i++];
      const kind = name.replace(/^(?:Is|In|gc=|General_Category=|Script=|sc=|\^)/, '');
      const set = /^(?:N|Nd|Digit)/i.test(kind) ? DIGIT : /^(?:Z|Zs|Space|White)/i.test(kind) ? SPACE : /^(?:P|S|Punct)/i.test(kind) ? [[33, 47], [58, 64], [91, 96], [123, 126]] : /^(?:Lu|Upper)/i.test(kind) ? [[65, 90]] : /^(?:Ll|Lower)/i.test(kind) ? [[97, 122]] : /^Alnum/i.test(kind) ? [...LETTER, ...DIGIT] : LETTER;
      return (c === 'P') !== name.startsWith('^') ? invert(set) : set;
    }
    if (c === '0' || (inClass && /[1-7]/.test(c))) {
      let o = c;
      while (o.length < 3 && /[0-7]/.test(s[i] || '')) o += s[i++];
      return [[parseInt(o, 8), parseInt(o, 8)]];
    }
    if (inClass && c === 'b') return [[8, 8]];
    if (/[A-Za-z0-9]/.test(c)) return null;
    return [[c.codePointAt(0), c.codePointAt(0)]];
  }

  function klass() {
    const not = eat('^');
    const set = [];
    let first = true;
    for (;;) {
      if (i >= s.length) throw new Error('unfinished class');
      if (s[i] === ']' && (js || !first)) break;
      first = false;
      if (!js && at('&&')) throw new Error('class intersection');
      if (at('[:')) {
        i += 2;
        const name = until(':');
        if (!eat(']')) throw new Error('bad class');
        set.push(...({ digit: DIGIT, space: SPACE, word: WORD, upper: [[65, 90]], lower: [[97, 122]], punct: [[33, 47], [58, 64], [91, 96], [123, 126]] }[name] || [...LETTER, ...(name === 'alnum' ? DIGIT : [])]));
        continue;
      }
      if (!js && s[i] === '[' && s[i + 1] === '^') throw new Error('nested class');
      const item = () => {
        if (s[i] !== '\\') return [[s[i].codePointAt(0), s[i++].codePointAt(0)]];
        i++;
        const letter = s[i];
        return escape(true) || [[letter.codePointAt(0), letter.codePointAt(0)]];
      };
      const a = item();
      const single = a.length === 1 && a[0][0] === a[0][1];
      if (single && s[i] === '-' && s[i + 1] !== ']' && i + 1 < s.length) {
        i++;
        const b = item();
        if (b.length === 1 && b[0][0] === b[0][1] && b[0][0] >= a[0][0]) set.push([a[0][0], b[0][0]]);
        else set.push(...a, [45, 45], ...b);
      } else set.push(...a);
    }
    i++;
    return chars(not ? invert(fold(set)) : fold(set));
  }

  function group() {
    if (!eat('?')) {
      if (!js && eat('*')) throw new Error('control verb');
      const n = ++groups;
      return finish((body) => ({ t: 'group', n, body }));
    }
    if (eat(':')) return finish((body) => body);
    if (eat('>')) return finish((body) => ({ t: 'atomic', body }));
    if (eat('|')) return finish((body) => body);
    if (eat('#')) return until(')'), EMPTY;
    for (const [mark, ahead, not] of [['<=', false, false], ['<!', false, true], ['=', true, false], ['!', true, true]]) if (eat(mark)) return finish((body) => ({ t: 'look', ahead, not, body }));
    if (eat('P=')) return { t: 'ref', n: named(until(')')) };
    if (eat('P<') || eat('<') || (!js && eat("'"))) {
      const from = s[i - 1];
      const n = ++groups;
      names.set(until(from === "'" ? "'" : '>'), n);
      return finish((body) => ({ t: 'group', n, body }));
    }
    const keep = { ...opt };
    let on = true;
    while (i < s.length && /[a-zA-Z^-]/.test(s[i])) {
      if (s[i] === '-') on = false;
      else if (s[i] in opt) opt[s[i]] = on;
      else if (!/[audluUgn^]/.test(s[i])) throw new Error('unknown group');
      i++;
    }
    if (eat(')')) return EMPTY;
    if (!eat(':')) throw new Error('unknown group');
    const node = finish((body) => body);
    Object.assign(opt, keep);
    return node;
  }
  function finish(make) {
    const keep = { ...opt };
    const body = alternatives();
    if (!eat(')')) throw new Error('unclosed group');
    Object.assign(opt, keep);
    return make(body);
  }
  const named = (name) => names.get(name) ?? (/^\d+$/.test(name) ? Number(name) : 0);

  function atom() {
    const c = s[i++];
    if (c === '(') return group();
    if (c === '[') return klass();
    if (c === '.') return chars(opt.s ? [[0, MAX_CP]] : invert(js ? LINE_END : [[10, 10]]));
    if (c === '^') return { t: 'bol', m: opt.m };
    if (c === '$') return { t: 'eol', m: opt.m, js };
    if (c !== '\\') return chars(fold([[c.codePointAt(0), c.codePointAt(0)]]));
    const e = s[i];
    if (!js && e === 'Q') {
      i++;
      const list = [];
      while (i < s.length && !at('\\E')) list.push(chars(fold([[s[i].codePointAt(0), s[i++].codePointAt(0)]])));
      eat('\\E');
      return { t: 'cat', list };
    }
    if (e === 'b' || e === 'B') return i++, { t: 'word', not: e === 'B' };
    if (!js && 'AGzZ'.includes(e)) return i++, e === 'A' || e === 'G' ? { t: 'bol', m: false } : { t: 'eol', m: false, js: e === 'z' };
    if (!js && e === 'R') return i++, chars(LINE_END);
    if (!js && e === 'K') return i++, EMPTY;
    if (e === 'k' && (s[i + 1] === '<' || (!js && /['{]/.test(s[i + 1] || '')))) {
      const end = { '<': '>', "'": "'", '{': '}' }[s[i + 1]];
      i += 2;
      return { t: 'ref', n: named(until(end)) };
    }
    if (/[1-9]/.test(e || '')) {
      let n = '';
      while (/\d/.test(s[i] || '') && n.length < 2) n += s[i++];
      return { t: 'ref', n: Number(n) };
    }
    const set = escape(false);
    if (!set) {
      if (!js) throw new Error('unknown escape');
      return one(s[i - 1].codePointAt(0));
    }
    return chars(fold(set));
  }

  function quantify(node) {
    for (;;) {
      let min;
      let max;
      if (eat('*')) [min, max] = [0, Infinity];
      else if (eat('+')) [min, max] = [1, Infinity];
      else if (eat('?')) [min, max] = [0, 1];
      else {
        const m = s[i] === '{' && /^\{(\d*)(?:(,)(\d*))?\}/.exec(s.slice(i, i + 24).join(''));
        if (!m || (!m[1] && !m[3])) return node;
        i += m[0].length;
        min = Number(m[1] || 0);
        max = m[2] ? (m[3] ? Number(m[3]) : Infinity) : min;
        if (max < min) throw new Error('bad count');
      }
      const lazy = eat('?');
      const greedyOnly = !lazy && !js && eat('+');
      node = { t: 'rep', min, max, lazy, body: node };
      if (greedyOnly) node = { t: 'atomic', body: node };
    }
  }

  function sequence() {
    const list = [];
    while (i < s.length && s[i] !== '|' && s[i] !== ')') {
      if (opt.x) {
        if (/\s/.test(s[i])) { i++; continue; }
        if (s[i] === '#') { while (i < s.length && s[i] !== '\n') i++; continue; }
      }
      if (/[*+?]/.test(s[i])) throw new Error('nothing to repeat');
      list.push(quantify(atom()));
    }
    return list.length === 1 ? list[0] : { t: 'cat', list };
  }
  function alternatives() {
    if (++depth > MAX_DEPTH) throw new Error('too deep');
    const list = [sequence()];
    while (eat('|')) list.push(sequence());
    depth--;
    return list.length === 1 ? list[0] : { t: 'alt', list };
  }

  const tree = alternatives();
  if (i < s.length) throw new Error('unbalanced');
  return tree;
}
