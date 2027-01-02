import crypto from 'node:crypto';
import pkg from '../version.js';

const PURL_TYPE = { npm: 'npm', PyPI: 'pypi', Go: 'golang', 'crates.io': 'cargo', Packagist: 'composer', RubyGems: 'gem', Maven: 'maven', NuGet: 'nuget', Pub: 'pub' };

export function purl(p) {
  const type = PURL_TYPE[p.ecosystem] || 'generic';
  let name = p.name;
  let ns = '';
  if (type === 'npm' && name.startsWith('@')) {
    const [scope, n] = name.split('/');
    ns = `${encodeURIComponent(scope)}/`;
    name = n;
  } else if ((type === 'golang' || type === 'composer') && name.includes('/')) {
    const i = name.lastIndexOf('/');
    ns = name.slice(0, i).split('/').map(encodeURIComponent).join('/') + '/';
    name = name.slice(i + 1);
  } else if (type === 'maven' && name.includes(':')) {
    const [group, artifact] = name.split(':');
    ns = `${encodeURIComponent(group)}/`;
    name = artifact;
  } else if (type === 'pypi') {
    name = name.toLowerCase().replace(/[-_.]+/g, '-');
  }
  return `pkg:${type}/${ns}${encodeURIComponent(name)}${p.version ? `@${encodeURIComponent(p.version)}` : ''}`;
}

export function toCycloneDx(root, pkgs, vulnsByKey = new Map()) {
  const components = [];
  const seen = new Set();
  for (const p of pkgs) {
    if (!p.version) continue;
    const ref = purl(p);
    if (seen.has(ref)) continue;
    seen.add(ref);
    components.push({
      type: 'library',
      'bom-ref': ref,
      name: p.name,
      version: p.version,
      purl: ref,
      scope: p.dev ? 'optional' : 'required',
      ...(p.license ? { licenses: [{ license: /^[A-Za-z0-9.+-]+$/.test(p.license) ? { id: p.license } : { name: p.license } }] } : {}),
      properties: [{ name: 'nemesis:source', value: p.file }, ...(p.direct ? [{ name: 'nemesis:direct', value: 'true' }] : [])],
    });
  }
  const vulnerabilities = [];
  for (const [k, list] of vulnsByKey) {
    const p = pkgs.find((x) => `${x.ecosystem}:${x.name}@${x.version}` === k);
    if (!p) continue;
    for (const v of list) {
      vulnerabilities.push({
        id: v.id,
        source: { name: 'OSV', url: `https://osv.dev/vulnerability/${v.id}` },
        ratings: [{ severity: v.severity || 'unknown', source: { name: 'OSV' } }],
        description: v.summary || '',
        affects: [{ ref: purl(p) }],
      });
    }
  }
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: { components: [{ type: 'application', name: 'nemesis', version: pkg.version }] },
      component: { type: 'application', name: root.split(/[\\/]/).pop() || 'project', 'bom-ref': 'root' },
    },
    components,
    ...(vulnerabilities.length ? { vulnerabilities } : {}),
  };
}
