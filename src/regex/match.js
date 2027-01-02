// Matches the way a backtracking engine does and counts the steps. It never runs the project's own patterns in a real
// engine, so a hostile pattern costs the scan a fixed number of steps and no more.

export const isWord = (cp) => (cp >= 48 && cp <= 57) || (cp >= 65 && cp <= 90) || cp === 95 || (cp >= 97 && cp <= 122);
export const holds = (set, cp) => {
  for (let k = 0; k < set.length; k++) if (cp >= set[k][0] && cp <= set[k][1]) return true;
  return false;
};

class Spent extends Error {}
const END = { t: 'end' };

// Turns the tree into steps that each know what comes after them.
function link(node, next) {
  switch (node.t) {
    case 'char': {
      const quick = new Uint8Array(128);
      for (let c = 0; c < 128; c++) quick[c] = holds(node.set, c) ? 1 : 0;
      return { t: 'char', set: node.set, quick, next };
    }
    case 'cat': return node.list.reduceRight((after, x) => link(x, after), next);
    case 'alt': return { t: 'alt', ways: node.list.map((x) => link(x, next)), next };
    case 'rep': {
      const again = { t: 'loop', min: node.min, max: node.max, lazy: node.lazy, body: null, next };
      again.body = link(node.body, again);
      return { t: 'enter', loop: again };
    }
    case 'group': return { t: 'open', next: link(node.body, { t: 'close', n: node.n, next }) };
    case 'atomic': return { t: 'atomic', body: link(node.body, END), next };
    case 'look': return { t: 'look', ahead: node.ahead, not: node.not, body: link(node.body, END), next };
    default: return { ...node, next };
  }
}

const linked = new WeakMap();

/** Steps needed to search `text` (code points) for the pattern, up to `limit`. `whole` and `start` pin the match. */
export function countSteps(tree, text, limit, { start = false, whole = false } = {}) {
  let first = linked.get(tree);
  if (!first) linked.set(tree, (first = link(tree, END)));
  let steps = 0;
  const n = text.length;

  // `loops` is a linked list with one entry for each repeat we are inside of: how many rounds, and where this one began.
  function run(from, begin, until) {
    const ways = [];
    let at = from;
    let pos = begin;
    let loops = null;
    let caps = null;
    for (;;) {
      if (++steps > limit) throw new Spent();
      let ok = true;
      switch (at.t) {
        case 'end':
          if (until === undefined || pos === until) return pos;
          ok = false;
          break;
        case 'char': {
          const c = text[pos];
          if (pos < n && (c < 128 ? at.quick[c] === 1 : holds(at.set, c))) {
            pos++;
            at = at.next;
          } else ok = false;
          break;
        }
        case 'alt':
          for (let k = at.ways.length - 1; k > 0; k--) ways.push(at.ways[k], pos, loops, caps);
          at = at.ways[0];
          break;
        case 'enter':
          loops = { of: at.loop, count: 0, from: -1, out: loops };
          at = at.loop;
          break;
        case 'loop': {
          const { count, from: began, out } = loops;
          if (count > at.min && pos === began) { ok = false; break; } // a round that matched nothing gets no other
          if (count >= at.max) {
            loops = out;
            at = at.next;
            break;
          }
          const more = { of: at, count: count + 1, from: pos, out };
          if (count < at.min) {
            loops = more;
            at = at.body;
          } else if (at.lazy) {
            ways.push(at.body, pos, more, caps);
            loops = out;
            at = at.next;
          } else {
            ways.push(at.next, pos, out, caps);
            loops = more;
            at = at.body;
          }
          break;
        }
        case 'open':
          caps = { n: 0, a: pos, b: 0, rest: caps };
          at = at.next;
          break;
        case 'close': {
          let c = caps;
          let inner = 0;
          while (c && (c.n !== 0 || inner)) {
            inner += c.n === 0 ? -1 : 1;
            c = c.rest;
          }
          caps = { n: at.n, a: c ? c.a : pos, b: pos, rest: caps };
          at = at.next;
          break;
        }
        case 'ref': {
          let c = caps;
          while (c && c.n !== at.n) c = c.rest;
          const size = c ? c.b - c.a : 0;
          ok = pos + size <= n;
          for (let k = 0; ok && k < size; k++) ok = text[c.a + k] === text[pos + k];
          pos += size;
          at = at.next;
          break;
        }
        case 'atomic': {
          const end = run(at.body, pos);
          ok = end >= 0;
          pos = end;
          at = at.next;
          break;
        }
        case 'look': {
          let found = false;
          if (at.ahead) found = run(at.body, pos) >= 0;
          else for (let a = pos; a >= 0 && pos - a <= 64 && !found; a--) found = run(at.body, a, pos) >= 0;
          ok = found !== at.not;
          at = at.next;
          break;
        }
        case 'bol':
          ok = pos === 0 || (at.m && text[pos - 1] === 10);
          at = at.next;
          break;
        case 'eol':
          ok = pos === n || (at.m && text[pos] === 10) || (!at.js && pos === n - 1 && text[pos] === 10);
          at = at.next;
          break;
        case 'word':
          ok = ((pos > 0 && isWord(text[pos - 1])) !== (pos < n && isWord(text[pos]))) !== at.not;
          at = at.next;
          break;
        default: throw new Error(`unknown step ${at.t}`);
      }
      if (ok) continue;
      if (!ways.length) return -1;
      caps = ways.pop();
      loops = ways.pop();
      pos = ways.pop();
      at = ways.pop();
    }
  }

  try {
    for (let from = 0; from <= n; from++) {
      if (run(first, from, whole ? n : undefined) >= 0) return { steps, matched: true, spent: false };
      if (start || whole) break;
    }
    return { steps, matched: false, spent: false };
  } catch (e) {
    if (e instanceof Spent) return { steps, matched: false, spent: true };
    throw e;
  }
}
