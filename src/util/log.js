// Terminal output. Colour only on a TTY, never when NO_COLOR is set.
const useColor = () => process.stderr.isTTY && !process.env.NO_COLOR && process.env.TERM !== 'dumb';

const wrap = (code) => (s) => (useColor() ? `\x1b[${code}m${s}\x1b[0m` : String(s));

export const c = {
  bold: wrap('1'),
  dim: wrap('2'),
  red: wrap('31'),
  green: wrap('32'),
  yellow: wrap('33'),
  blue: wrap('34'),
  magenta: wrap('35'),
  cyan: wrap('36'),
  gray: wrap('90'),
};

let quiet = false;
export function setQuiet(v) {
  quiet = !!v;
}

export const log = {
  info: (...a) => !quiet && process.stderr.write(a.join(' ') + '\n'),
  step: (...a) => !quiet && process.stderr.write(c.cyan('› ') + a.join(' ') + '\n'),
  ok: (...a) => !quiet && process.stderr.write(c.green('✓ ') + a.join(' ') + '\n'),
  warn: (...a) => process.stderr.write(c.yellow('! ') + a.join(' ') + '\n'),
  error: (...a) => process.stderr.write(c.red('✗ ') + a.join(' ') + '\n'),
  out: (s) => process.stdout.write(s.endsWith('\n') ? s : s + '\n'),
};

export const SEVERITY_ORDER = ['info', 'low', 'medium', 'high', 'critical'];

export function sevRank(s) {
  const i = SEVERITY_ORDER.indexOf(String(s || '').toLowerCase());
  return i < 0 ? 0 : i;
}

export function sevColor(s) {
  switch (s) {
    case 'critical':
      return c.magenta;
    case 'high':
      return c.red;
    case 'medium':
      return c.yellow;
    case 'low':
      return c.blue;
    default:
      return c.gray;
  }
}
