// Finds regular expressions that a short piece of text can keep busy for minutes. For each repeat in the pattern it
// writes text that ought to be hard (the part before it, then many copies of what it repeats, then something that does
// not fit), counts the steps on growing copies, and reports only what was seen to blow up.
import { parseRegex } from './parse.js';
import { countSteps, holds } from './match.js';

const SAMPLES = Array.from('a1 _-.,:;!?/\\"\'<>()[]{}=&#%@+*~\n\t0zAZé\u0000').map((c) => c.codePointAt(0));
const SHORT_RUN = 60000; // steps for one try
const LONG_RUN = 400000;
const GROW_RUN = 1500000;
const PER_PATTERN = 4000000;
class Tired extends Error {}
const show = (cps) => String.fromCodePoint(...cps);

/** null, or { degree: Infinity | 3 | 2, factor, prefix, pump, suffix, repeats, length }. 3 means the third power or worse. */
export function findHang(source, flags = '', { js = false, start = false, whole = false, meter = { left: Infinity } } = {}) {
  let tree;
  try {
    tree = shorten(parseRegex(source, flags, { js }));
  } catch {
    return null;
  }
  const reps = [];
  const sets = [];
  collect(tree, [], reps, sets);
  if (!reps.length) return null;
  const alphabet = kinds(sets);
  // Characters a match can begin with. Hidden inside a repeat, each of them is one more place to start from.
  const firsts = (tree.t === 'alt' ? tree.list : [tree]).map((x) => example(x, alphabet)[0]).filter((c) => c !== undefined);
  const budget = { left: PER_PATTERN };
  const steps = (cps, limit = SHORT_RUN) => {
    // Stopping because the allowance is used up says nothing about the pattern.
    if (budget.left < limit || meter.left <= 0) throw new Tired();
    const r = countSteps(tree, cps, limit, { start, whole });
    budget.left -= r.steps;
    meter.left -= r.steps;
    return r;
  };

  const tried = new Set();
  const tries = [];
  const add = (prefix, pump) => {
    if (!pump.length || pump.length > 40) return;
    const k = `${show(prefix)}\u0001${show(pump)}`;
    if (tried.has(k) || tries.length >= 100) return;
    tried.add(k);
    tries.push({ prefix, pump });
  };
  for (const { rep, before } of reps) {
    const prefix = before.flatMap((x) => example(x, alphabet));
    const longer = before.flatMap((x) => example(x, alphabet, 1));
    const pumps = examples(rep.body, alphabet, firsts);
    for (const p of pumps) add(prefix, p);
    if (longer.length !== prefix.length) for (const p of pumps) add(longer, p);
    // A search starts over at every place that looks like the beginning.
    if (prefix.length && !start && !whole) {
      add([], prefix);
      for (const p of pumps.slice(0, 2)) add([], [...prefix, ...p]);
    }
  }
  const odd = [33, 0, 10].find((c) => !sets.some((s) => holds(s, c)));
  const suffixes = [[odd ?? 33], [], ...(odd === 10 ? [] : [[10]])];

  // Most text is easy, and one look at a medium length settles that. The rest is measured with the heaviest first, so
  // that an easy weakness near the front of a long pattern cannot use up the allowance before a bad one has its turn.
  const slow = [];
  try {
    for (const t of tries) {
      for (const suffix of suffixes) {
        const text = (n) => {
          const out = t.prefix.slice();
          for (let k = 0; k < n; k++) out.push(...t.pump);
          out.push(...suffix);
          return out;
        };
        const probe = text(Math.max(40, Math.ceil(120 / t.pump.length)));
        const weight = steps(probe).steps / probe.length;
        if (weight >= 24) slow.push({ t, suffix, text, weight });
      }
    }
  } catch (e) {
    if (!(e instanceof Tired)) throw e;
  }
  slow.sort((x, y) => y.weight - x.weight);
  const each = (allowance, look) => {
    budget.left = allowance;
    try {
      for (const s of slow) {
        const found = look(s);
        if (found) return found;
      }
    } catch (e) {
      if (!(e instanceof Tired)) throw e;
    }
    return null;
  };
  const report = ({ t, suffix, text }, repeats) => describe(t, suffix, repeats, text(repeats).length);
  const endless = each(PER_PATTERN, (s) => {
    const e = explodes(s.text, steps);
    return e && { degree: Infinity, factor: e.factor, ...report(s, e.repeats) };
  });
  if (endless) return endless;
  let worst = null;
  each(2 * PER_PATTERN, (s) => {
    const degree = grows(s.text, s.t.pump.length, steps);
    if (degree >= 2 && (!worst || degree > worst.degree)) worst = { degree, ...report(s, Math.ceil(50000 / s.t.pump.length)) };
    return worst?.degree === 3; // nothing worse is left to find
  });
  return worst;
}

const describe = (t, suffix, repeats, length) => ({ prefix: show(t.prefix), pump: show(t.pump), suffix: show(suffix), repeats, length });

// Adding a copy multiplies exponential work by the same factor every time. For a power of the length the factor sinks
// towards 1 as the text grows, so at n copies anything clearly above (1 + 1/n) to the fifth is not a power.
function explodes(text, steps) {
  if (!steps(text(40)).spent) return null;
  const seen = [];
  for (let n = 1; n <= 40; n++) {
    const r = steps(text(n), LONG_RUN);
    if (r.spent) {
      const last = n - 1;
      if (last < 3) return null;
      const factor = Math.sqrt(seen[last] / seen[last - 2]);
      return factor >= 1 + 9 / Math.max(last, 6) ? { repeats: n, factor } : null;
    }
    seen[n] = r.steps;
  }
  return null;
}

// The power of the length the work grows with: 0 when it is about in step with the text. Running out of steps is no
// proof of anything, because easy work can be large too, so only growth that was seen counts: the text gets half as
// long again each time, and the last two that finished are compared.
function grows(text, size, steps) {
  let n = Math.max(LIMIT, Math.round(30 / size));
  let last = steps(text(n), GROW_RUN);
  if (last.spent) return 2;
  let power = 2;
  for (let k = 0; k < 6; k++) {
    const longer = Math.ceil(n * 1.5);
    const now = steps(text(longer), GROW_RUN);
    if (now.spent) break;
    power = Math.log2(now.steps / last.steps) / Math.log2(longer / n);
    if (power < 1.3) return 0;
    n = longer;
    last = now;
  }
  return power > 2.5 ? 3 : power > 1.7 ? 2 : 0;
}

// A repeat with a limit, such as {0,800}, stops making more work once the text is longer than the limit. Measured on
// short text it would look worse than it is, so limits are brought down below the lengths that are tried.
const LIMIT = 10;
function shorten(node) {
  if (node.t === 'cat' || node.t === 'alt') return { ...node, list: node.list.map(shorten) };
  if (node.t === 'rep') return { ...node, min: Math.min(node.min, LIMIT), max: node.max === Infinity ? Infinity : Math.min(node.max, LIMIT), body: shorten(node.body) };
  return node.body ? { ...node, body: shorten(node.body) } : node;
}

// Every repeat that can go on, with what has to be matched before it.
function collect(node, before, reps, sets) {
  if (node.t === 'char') sets.push(node.set);
  else if (node.t === 'cat') node.list.forEach((x, k) => collect(x, [...before, ...node.list.slice(0, k)], reps, sets));
  else if (node.t === 'alt') node.list.forEach((x) => collect(x, before, reps, sets));
  else if (node.t === 'rep') {
    if (node.max >= LIMIT) reps.push({ rep: node, before });
    collect(node.body, before, reps, sets);
  } else if (node.body) collect(node.body, before, reps, sets);
}

// One character for each way the sets of this pattern can tell characters apart.
function kinds(sets) {
  const seen = new Map();
  const points = new Set(SAMPLES);
  for (const s of sets) for (const [a, b] of s.slice(0, 40)) for (const c of [a, b, a - 1, b + 1]) if (c >= 0 && c <= 0x10ffff && !(c >= 0xd800 && c <= 0xdfff)) points.add(c);
  for (const c of [...points].slice(0, 400)) {
    const k = sets.map((s) => (holds(s, c) ? 1 : 0)).join('');
    if (!seen.has(k)) seen.set(k, c);
  }
  return [...seen].sort((x, y) => count(y[0]) - count(x[0])).map((x) => x[1]);
}
const count = (k) => k.split('1').length;

const MAX_EXAMPLE = 1000; // counts inside counts would otherwise write millions of characters

// The shortest text a part accepts, as far as that can be told without looking at what is around it.
function example(node, alphabet, rounds = 0) {
  switch (node.t) {
    case 'char': {
      const c = alphabet.find((x) => holds(node.set, x)) ?? node.set[0]?.[0];
      return c === undefined ? [] : [c];
    }
    case 'cat': {
      const out = [];
      for (const x of node.list) if (out.length < MAX_EXAMPLE) out.push(...example(x, alphabet, rounds));
      return out;
    }
    case 'alt': return example(node.list[0], alphabet, rounds);
    case 'rep': {
      const n = Math.max(node.min, Math.min(rounds, node.max));
      const body = n ? example(node.body, alphabet, rounds) : [];
      const out = [];
      for (let k = 0; k < n && out.length < MAX_EXAMPLE; k++) out.push(...body);
      return out;
    }
    case 'group': case 'atomic': return example(node.body, alphabet, rounds);
    default: return [];
  }
}

function examples(node, alphabet, firsts) {
  const out = [];
  const add = (x) => x.length && out.length < 14 && out.push(x);
  if (node.t === 'char') {
    for (const c of alphabet) if (holds(node.set, c) && out.length < 8) add([c]);
    return out;
  }
  if (node.t === 'group' || node.t === 'atomic') return examples(node.body, alphabet, firsts);
  if (node.t === 'alt') {
    for (const x of node.list.slice(0, 8)) for (const e of examples(x, alphabet, firsts).slice(0, 3)) add(e);
    return out;
  }
  add(example(node, alphabet, 0));
  add(example(node, alphabet, 1));
  if (node.t === 'cat') {
    node.list.forEach((x, k) => {
      if (x.t !== 'char') return;
      for (const c of firsts.slice(0, 3)) if (holds(x.set, c)) add(node.list.flatMap((y, j) => (j === k ? [c] : example(y, alphabet))));
    });
  }
  if (node.t === 'rep') for (const e of examples(node.body, alphabet, firsts)) add(e);
  if (node.t === 'cat') for (const x of node.list) if (x.t === 'rep' || x.t === 'group') for (const e of examples(x, alphabet, firsts).slice(0, 4)) add(e);
  return out;
}
