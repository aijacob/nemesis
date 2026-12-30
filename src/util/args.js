// Tiny argument parser: positional args, --flag, --key value, --key=value, --no-flag.
// Repeated flags listed in `multi` collect into arrays.
// With `known`, an option outside that list is an error instead of being ignored.
export function parseArgs(argv, { boolean = [], multi = [], collect = [], alias = {}, known = null } = {}) {
  const out = Object.assign(Object.create(null), { _: [] });
  const bools = new Set(boolean);
  const multis = new Set(multi);
  const collects = new Set(collect);
  const allowed = known && new Set([...boolean, ...multi, ...collect, ...Object.values(alias), ...known]);
  const check = (key, shown) => {
    if (allowed && !allowed.has(key)) throw new Error(`unknown option ${shown}${suggest(key, allowed)}. Run: nemesis help <command>`);
  };
  for (let i = 0; i < argv.length; i++) {
    let a = argv[i];
    if (a === '--') {
      out._.push(...argv.slice(i + 1));
      break;
    }
    if (a.startsWith('-') && !a.startsWith('--') && a.length === 2) {
      a = '--' + (alias[a.slice(1)] || a.slice(1));
    }
    if (!a.startsWith('--')) {
      out._.push(a);
      continue;
    }
    let key = a.slice(2);
    let val;
    const eq = key.indexOf('=');
    if (eq >= 0) {
      val = key.slice(eq + 1);
      key = key.slice(0, eq);
    }
    key = alias[key] || key;
    if (key.startsWith('no-') && val === undefined) {
      check(key.slice(3), `--${key}`);
      out[camel(key.slice(3))] = false;
      continue;
    }
    const k = camel(key);
    check(key, `--${key}`);
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    if (val === undefined) {
      if (bools.has(key) || bools.has(k)) {
        val = true;
      } else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
        val = argv[++i];
      } else {
        val = true;
      }
    }
    if (collects.has(key) || collects.has(k)) {
      out[k] = (out[k] || []).concat(String(val));
    } else if (multis.has(key) || multis.has(k)) {
      out[k] = (out[k] || []).concat(String(val).split(',').filter(Boolean));
    } else {
      // nemesis-ignore NMS-WEB-063 (null-prototype object, __proto__/constructor keys skipped above)
      out[k] = val;
    }
  }
  return out;
}

function camel(s) {
  return s.replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
}

// "--fail-onn" -> ' (did you mean --fail-on?)', or '' when nothing is close.
function suggest(key, allowed) {
  let best = null;
  let bestDistance = 3;
  for (const name of allowed) {
    const d = name.replace(/-/g, '') === key.replace(/-/g, '') ? 0 : distance(key.slice(0, 40), name);
    if (d < bestDistance) [best, bestDistance] = [name, d];
  }
  return best ? ` (did you mean --${best}?)` : '';
}

function distance(a, b) {
  let row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++) next[j] = Math.min(next[j - 1] + 1, row[j] + 1, row[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    row = next;
  }
  return row[b.length];
}
