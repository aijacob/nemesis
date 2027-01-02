// Finds the regular expressions written in a source file: [{ source, flags, index, js, start, whole }].
// Go and Rust are left out on purpose. Their standard engines take the same time whatever the text is.
const BACKTRACKS = new Set(['js', 'ts', 'py', 'java', 'kotlin', 'php', 'rb', 'cs']);
export const hasRegexes = (lang) => BACKTRACKS.has(lang);
const MAX_LINE = 4000;

export function extractRegexes(text, lang) {
  if (!hasRegexes(lang)) return [];
  const list = lang === 'js' || lang === 'ts' ? fromJs(text) : lang === 'rb' ? fromRuby(text) : fromCalls(text, lang);
  return list.filter((r) => r.source.length > 2 && /[*+{]/.test(r.source));
}

// ---------- JavaScript and TypeScript ----------
// After one of these a slash begins a regular expression. After a value it divides.
const BEFORE_REGEX = /(?:^|[=(,:;!&|?{}[+\-*%~^<>]|\b(?:return|typeof|case|in|of|do|else|void|delete|throw|new|yield|await|default))$/;

function fromJs(text) {
  const out = [];
  const n = text.length;
  const inTemplate = []; // braces open inside each ${ } we are in
  let before = ''; // the last few characters that count
  let i = 0;
  let misses = 0;
  const note = (c) => (before = (before + c).slice(-24));
  const endOfLine = (from) => {
    const z = text.indexOf('\n', from);
    return z < 0 ? n : z;
  };
  const template = () => {
    while (i < n && text[i] !== '`') {
      if (text[i] === '\\') i++;
      else if (text[i] === '$' && text[i + 1] === '{') {
        i += 2;
        inTemplate.push(0);
        before = '{';
        return;
      }
      i++;
    }
    i++;
    note('`');
  };
  while (i < n) {
    const c = text[i];
    if (c === '/' && text[i + 1] === '/') i = endOfLine(i);
    else if (c === '/' && text[i + 1] === '*') {
      const z = text.indexOf('*/', i + 2);
      i = z < 0 ? n : z + 2;
    } else if (c === '"' || c === "'") {
      const from = i++;
      while (i < n && text[i] !== c && text[i] !== '\n') i += text[i] === '\\' ? 2 : 1;
      if (text[i] === c && /RegExp\($/.test(before)) {
        const flags = /^\s*,\s*["'`]([a-z]*)["'`]/.exec(text.slice(i + 1, i + 40));
        if (/^\s*[,)]/.test(text.slice(i + 1, i + 40))) out.push({ source: unescapeJs(text.slice(from + 1, i)), flags: flags ? flags[1] : '', index: from, js: true });
      }
      i++;
      note('"');
    } else if (c === '`') {
      const raw = /String\.raw$/.test(before);
      const from = ++i;
      const made = /RegExp\((?:String\.raw)?$/.test(before);
      template();
      const inner = text.slice(from, i - 1);
      if (made && text[i - 1] === '`' && !inner.includes('${')) out.push({ source: raw ? inner : unescapeJs(inner), flags: '', index: from, js: true });
    } else if (c === '/' && BEFORE_REGEX.test(before)) {
      const from = i;
      const j = endOfLiteral(text, i);
      if (j < 0) {
        // A line full of these is not code.
        i = ++misses % 50 ? i + 1 : endOfLine(i);
        note('/');
        continue;
      }
      const flags = /^[a-z]*/.exec(text.slice(j + 1, j + 12))[0];
      out.push({ source: text.slice(from + 1, j), flags: flags.replace(/[dgy]/g, ''), index: from, js: true, start: flags.includes('y') });
      i = j + 1 + flags.length;
      note(')');
    } else if (/\s/.test(c)) {
      if (/[\w$]$/.test(before)) note(' ');
      i++;
    } else {
      if (inTemplate.length) {
        const top = inTemplate.length - 1;
        if (c === '{') inTemplate[top]++;
        else if (c === '}' && inTemplate[top]-- === 0) {
          inTemplate.pop();
          i++;
          template();
          continue;
        }
      }
      // A space only matters between words: `return /x/` but not `a / b`.
      if (before.endsWith(' ')) before = /[\w$]/.test(c) ? before : before.slice(0, -1);
      note(c);
      i++;
      continue;
    }
    if (before.endsWith(' ') && text[i] === '/' && !/[/*]/.test(text[i + 1] || '')) before = before.slice(0, -1);
  }
  return out;
}

/** The slash that ends the literal beginning at `from`, or -1. One in [brackets] does not count. */
function endOfLiteral(text, from) {
  let inClass = false;
  for (let j = from + 1; j < text.length && text[j] !== '\n' && j - from < MAX_LINE; j++) {
    if (text[j] === '\\') j++;
    else if (text[j] === '[') inClass = true;
    else if (text[j] === ']') inClass = false;
    else if (text[j] === '/' && !inClass) return j;
  }
  return -1;
}

/** Tells whether a place is in a comment line. Asked from front to back, so each line is looked up once. */
function commentLines(text, mark) {
  let from = 0;
  let to = -1;
  let is = false;
  return (index) => {
    while (to < index) {
      from = to + 1;
      to = text.indexOf('\n', from);
      if (to < 0) to = text.length;
      if (to >= index) is = mark.test(text.slice(from, from + 200));
    }
    return is;
  };
}

const unescapeJs = (s) => s.replace(/\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[^])/g, (all, e) => {
  if (/^[ux]./.test(e)) return String.fromCodePoint(Math.min(0x10ffff, parseInt(e.replace(/[ux{}]/g, ''), 16)));
  return { n: '\n', r: '\r', t: '\t', f: '\f', v: '\v', b: '\b', 0: '\0', '\n': '' }[e] ?? e;
});

// ---------- Languages that hand a string to a function ----------
const CALLS = {
  py: /\b(?:re|regex)\s*\.\s*(compile|match|fullmatch|search|findall|finditer|sub|subn|split)\s*\(\s*(?=[rRbBuU]{0,2}["'])/g,
  java: /\bPattern\s*\.\s*(compile|matches)\s*\(\s*(?=")|\.\s*(matches|replaceAll|replaceFirst|split)\s*\(\s*(?=")/g,
  kotlin: /\b(Regex|toPattern)\s*\(\s*(?=")|\bPattern\s*\.\s*(compile)\s*\(\s*(?=")/g,
  cs: /\bnew\s+(Regex)\s*\(\s*(?=@?")|\bRegex\s*\.\s*(?:IsMatch|Matches|Match|Replace|Split)\s*\([^,"()\n]{1,200},\s*(?=@?")|\bGeneratedRegex\s*\(\s*(?=@?")/g,
  php: /\bpreg_(match|match_all|replace|replace_callback|split|grep|quote)\s*\(\s*(?=["'])/g,
};
const FLAG_WORDS = [[/\b(?:re|regex)\.(?:I|IGNORECASE)\b|CASE_INSENSITIVE|IGNORE_CASE|IgnoreCase/, 'i'], [/\b(?:re|regex)\.(?:M|MULTILINE)\b|\bMULTILINE\b|\bMultiline\b/, 'm'], [/\b(?:re|regex)\.(?:S|DOTALL)\b|\bDOTALL\b|DOT_MATCHES_ALL|\bSingleline\b/, 's'], [/\b(?:re|regex)\.(?:X|VERBOSE)\b|Pattern\.COMMENTS|RegexOption\.COMMENTS|IgnorePatternWhitespace/, 'x']];

function fromCalls(text, lang) {
  const out = [];
  const inComment = commentLines(text, /^\s*(?:\/\/|\*|#)/);
  let done = 0; // text already read, so a string that never ends is not read again from inside
  for (const m of text.matchAll(CALLS[lang])) {
    const index = m.index;
    if (index < done) continue;
    if (inComment(index)) continue;
    const name = m.slice(1).find(Boolean) || '';
    let at = index + m[0].length;
    let source = '';
    let read = 0;
    // "a" "b" and "a" + "b" are one string.
    for (;;) {
      const s = readString(text, at, lang);
      if (!s) break;
      at = done = s.end;
      if (s.value === null || source.length > MAX_LINE) {
        read = 0;
        break;
      }
      source += s.value;
      read++;
      const more = (lang === 'py' ? /^\s*(?=[rRbBuU]{0,2}["'])/ : /^\s*\+\s*(?=@?")/).exec(text.slice(at, at + 400));
      if (!more) break;
      at += more[0].length;
    }
    const tail = restOfCall(text, at);
    // Only part of the pattern is written here, or the engine was told to give up in time.
    if (!read || !/^\s*[,)]/.test(tail) || /NonBacktracking|TimeSpan/.test(tail)) continue;
    let flags = FLAG_WORDS.filter(([re]) => re.test(tail)).map((f) => f[1]).join('');
    if (lang === 'php') {
      const close = { '(': ')', '[': ']', '{': '}', '<': '>' }[source[0]] || source[0];
      const z = source.lastIndexOf(close);
      if (z < 1 || /[\w\s\\]/.test(source[0])) continue;
      flags = source.slice(z + 1);
      source = source.slice(1, z);
    }
    out.push({ source, flags, index, js: false, start: lang === 'py' && name === 'match', whole: name === 'fullmatch' || name === 'matches' });
  }
  return out;
}

/** What follows up to the bracket that closes the call, without the words inside strings. */
function restOfCall(text, at) {
  let out = '';
  let depth = 0;
  let quote = '';
  for (let i = at; i < text.length && i - at < 600; i++) {
    const c = text[i];
    if (quote) {
      if (c === '\\') i++;
      else if (c === quote) quote = '';
      continue;
    }
    if (c === '"' || c === "'") quote = c;
    else if (c === '(') depth++;
    else if (c === ')' && depth-- === 0) return `${out})`;
    out += c;
  }
  return out;
}

/** { value, end }. The value is null when the string is not finished or not known here. */
function readString(text, at, lang) {
  const m = /^([rRbBuU]{0,2}|@)("""|'''|"|')/.exec(text.slice(at, at + 5));
  if (!m) return null;
  const quote = m[2];
  const raw = /[rR@]/.test(m[1]) || (lang === 'kotlin' && quote === '"""');
  let i = at + m[0].length;
  let value = '';
  for (; i < text.length; i++) {
    if (text.startsWith(quote, i)) {
      if (m[1] === '@' && text[i + 1] === '"') {
        value += '"';
        i++;
        continue;
      }
      return { value, end: i + quote.length };
    }
    const c = text[i];
    if (quote.length === 1 && c === '\n' && m[1] !== '@' && lang !== 'php') return { value: null, end: i };
    if (value.length > MAX_LINE) return { value: null, end: i };
    // Kotlin and PHP put values into strings. A pattern with one is not known here.
    if (c === '$' && /[A-Za-z_{]/.test(text[i + 1] || '') && (lang === 'kotlin' || (lang === 'php' && quote === '"'))) return { value: null, end: i };
    if (c !== '\\') value += c;
    else if (raw) value += lang === 'py' ? c + text[++i] : c;
    else if (lang === 'php' && quote === "'") value += /[\\']/.test(text[i + 1]) ? text[++i] : c;
    else {
      const e = text[++i];
      if (e === 'u' || (e === 'x' && lang !== 'java' && lang !== 'kotlin')) {
        const h = /^[0-9a-fA-F]{2,4}/.exec(text.slice(i + 1, i + (e === 'x' ? 3 : 5)));
        if (!h) return { value: null, end: i };
        value += String.fromCharCode(parseInt(h[0], 16));
        i += h[0].length;
      } else {
        const plain = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', 0: '\0', '\n': '' }[e];
        // Python and PHP keep a backslash they do not know, so "\d" is still \d.
        value += plain ?? (/[\\"'$]/.test(e) ? e : c + e);
      }
    }
  }
  return { value: null, end: i };
}

// ---------- Ruby ----------
const RUBY = /(?:=~|!~|[(,=|{]|\b(?:when|if|unless|and|or|return|match\??|scan|split|g?sub!?))[ \t]*\/(?![\s/=])/g;
function fromRuby(text) {
  const out = [];
  const inComment = commentLines(text, /^\s*#/);
  let done = 0;
  for (const m of text.matchAll(RUBY)) {
    const from = m.index + m[0].length - 1;
    if (from < done || inComment(m.index)) continue;
    const z = endOfLiteral(text, from);
    if (z < 0) {
      done = Math.min(text.length, from + MAX_LINE);
      const end = text.indexOf('\n', from);
      if (end >= 0 && end < done) done = end;
      continue;
    }
    done = z + 1;
    const flags = /^[imxounse]*/.exec(text.slice(z + 1, z + 9))[0];
    const source = text.slice(from + 1, z);
    // A division such as `(a / b) / c` is followed by a value. A pattern is not.
    if (source.includes('#{') || !/^\s*(?:[,)\]}.;&|?#]|$|then\b|do\b|and\b|or\b)/.test(text.slice(z + 1 + flags.length, z + 60).split('\n')[0])) continue;
    // In Ruby ^ and $ always work on lines, and /m lets a dot match a new line.
    out.push({ source, flags: `${flags.replace(/[ounse]/g, '').replace('m', 's')}m`, index: from, js: false });
  }
  return out;
}
