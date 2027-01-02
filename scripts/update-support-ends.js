// Refreshes support-ends.js from https://endoflife.date (data under the MIT license). Run: node scripts/update-support-ends.js
import { writeFileSync } from 'node:fs';

// The name of the Docker image, and its page on endoflife.date.
const PAGES = { alpine: 'alpine-linux', debian: 'debian', ubuntu: 'ubuntu', node: 'nodejs', python: 'python', php: 'php', golang: 'go', ruby: 'ruby', postgres: 'postgresql', mysql: 'mysql', nginx: 'nginx' };

const q = (s) => `'${s}'`;
let text = "// When each version stops getting security fixes, from https://endoflife.date (MIT). Refreshed by scripts/update-support-ends.js.\nexport const SUPPORT_ENDS = {\n";
for (const [image, page] of Object.entries(PAGES)) {
  const res = await fetch(`https://endoflife.date/api/${page}.json`);
  if (!res.ok) throw new Error(`${page}: HTTP ${res.status}, nothing written`);
  const ends = [];
  for (const c of await res.json()) {
    if (typeof c.eol !== 'string') continue;
    ends.push([String(c.cycle), c.eol]);
    if (c.codename && /^(?:debian|ubuntu)$/.test(image)) ends.push([c.codename.split(' ')[0].toLowerCase(), c.eol]);
  }
  if (!ends.length) throw new Error(`${page}: no dates, nothing written`);
  text += `  ${image}: {${ends.map(([v, d]) => `${q(v)}: ${q(d)}`).join(', ')}},\n`;
}
writeFileSync(new URL('../src/audit/support-ends.js', import.meta.url), `${text}};\n`);
