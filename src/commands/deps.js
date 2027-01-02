import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from '../config.js';
import { findLockfiles, parseLockfile, directDependencies } from '../deps/parsers.js';
import { gradleDeclared } from '../deps/gradle.js';
import { queryOsv, osvDetails, severityOf, fixedVersions, existsInRegistry, typosquatOf, licenseRisk, key } from '../deps/checks.js';
import { exploitData, annotate, exploitText, cvesOf } from '../deps/exploited.js';
import { toCycloneDx } from '../deps/sbom.js';
import { fingerprint } from '../scan/engine.js';
import { saveRun, summarize, suppressedSet } from '../store.js';
import { finish } from './scan.js';
import { pool } from '../verify/verifier.js';
import { log, c, sevRank } from '../util/log.js';
import { setOffline, isOffline } from '../util/net.js';
import pkg from '../version.js';

export const HELP = `nemesis deps [path] [options]
nemesis sbom [path] -o sbom.cdx.json

Audit dependencies across npm, PyPI, Go, crates.io, Packagist, RubyGems, Pub and NuGet lockfiles,
and Gradle projects (Android, Kotlin, Java): lockfiles, version catalogs and build files.
  - known vulnerabilities and malicious packages (OSV.dev, free, no key)
  - which of them attackers use now (CISA KEV) or probably will soon (EPSS), so you know what to fix first
  - versions published in the last few days, before anyone had time to notice a hijack
  - packages that run a script when they are installed
  - typosquats of popular packages
  - hallucinated packages: dependencies that do not exist in the registry
    (an AI assistant invented the name; an attacker can register it) and brand-new packages
  - packages installed from outside the registry
  - license risk (strong copyleft, non-commercial, unlicensed)

Options
  --sbom <file>        also write a CycloneDX 1.5 SBOM
  --cooldown <days>    how new a locked version may be (default 3, 0 turns the check off)
  --no-exploited       skip the CISA and EPSS lookups
  --no-check-registry  skip the registry lookups for direct dependencies
  --format, -o, --fail-on, --offline   as in scan
`;

export async function depsCommand(args) {
  const root = path.resolve(args._[0] || '.');
  const cfg = loadConfig(root, args);
  if (cfg.offline) setOffline(true);
  const startedAt = new Date().toISOString();
  const notes = [];
  const lockfiles = findLockfiles(root, cfg);
  let pkgs = [];
  for (const lf of lockfiles) {
    try {
      pkgs.push(...parseLockfile(lf.abs, lf.rel));
    } catch (e) {
      notes.push(`could not parse ${lf.rel}: ${e.message}`);
    }
  }
  const gradle = gradleDeclared(root, cfg, pkgs);
  pkgs.push(...gradle.pkgs);
  const direct = directDependencies(root);
  log.step(`Found ${pkgs.length} package(s) in ${lockfiles.length} lockfile(s)${lockfiles.length ? `: ${lockfiles.map((l) => l.rel).join(', ')}` : ''}${gradle.pkgs.length ? `, ${gradle.pkgs.length} of them named in Gradle build files` : ''}`);
  notes.push(...gradle.notes);
  if (!lockfiles.length && direct.length) notes.push('No lockfile found. Versions are unpinned, so vulnerability results are incomplete. Commit a lockfile.');

  if (args.sbomOnly) {
    const out = args.output || 'sbom.cdx.json';
    fs.writeFileSync(path.resolve(String(out)), JSON.stringify(toCycloneDx(root, pkgs), null, 2));
    log.ok(`CycloneDX SBOM with ${pkgs.filter((p) => p.version).length} components written to ${out}`);
    return 0;
  }

  const findings = [];
  const add = (f) => findings.push({ column: 1, line: 0, source: 'deps', category: 'dependencies', ...f });

  // 1. Known vulnerabilities and malicious packages
  const vulnsByKey = new Map();
  if (!isOffline() && pkgs.length) {
    log.step('Checking OSV.dev for known vulnerabilities and malicious packages');
    try {
      const hits = await queryOsv(pkgs);
      const ids = [...new Set([...hits.values()].flat())];
      await pool(ids.slice(0, 400), 8, (id) => osvDetails(id));
      let threat = { kev: new Map(), epss: new Map() };
      if (args.exploited !== false && ids.length) {
        const known = await Promise.all(ids.slice(0, 400).map((id) => osvDetails(id)));
        const data = await exploitData(known.flatMap((d) => cvesOf({ id: d.id, aliases: d.aliases })));
        notes.push(...data.notes);
        threat = data;
      }
      for (const [k, list] of hits) {
        const p = pkgs.find((x) => key(x) === k);
        const details = [];
        for (const id of list) {
          const d = await osvDetails(id);
          details.push(annotate({ id, summary: d.summary || d.details?.slice(0, 160) || '', severity: severityOf(d), aliases: d.aliases || [], fixed: fixedVersions(d, p) }, threat));
        }
        vulnsByKey.set(k, details);
        const malicious = details.filter((d) => d.id.startsWith('MAL-'));
        if (malicious.length) {
          add({
            id: fingerprint('NMS-DEP-002', p.file, `${p.name}@${p.version}`),
            ruleId: 'NMS-DEP-002',
            title: `Malicious package: ${p.name}@${p.version}`,
            severity: 'critical',
            cwe: 'CWE-506',
            file: p.file,
            status: 'confirmed',
            package: p,
            advisories: malicious,
            verification: { explanation: `${malicious.map((m) => m.id).join(', ')}: ${malicious[0].summary || 'reported as malicious code'}. Remove it, rotate any secrets on machines that installed it, and check CI logs.`, fix: 'Remove the package and reinstall from a clean lockfile.' },
          });
        }
        const real = details.filter((d) => !d.id.startsWith('MAL-'));
        if (!real.length) continue;
        const worst = real.reduce((a, b) => (sevRank(b.severity) > sevRank(a.severity) ? b : a));
        const attacked = real.some((d) => d.exploited);
        const fixes = [...new Set(real.flatMap((d) => d.fixed))].sort(cmpVersion);
        add({
          id: fingerprint('NMS-DEP-001', p.file, `${p.name}@${p.version}`),
          ruleId: 'NMS-DEP-001',
          title: `${p.name}@${p.version} has ${real.length} known vulnerabilit${real.length === 1 ? 'y' : 'ies'}${attacked ? ', used in real attacks' : ''}`,
          severity: attacked ? 'critical' : worst.severity,
          exploited: attacked || undefined,
          cwe: 'CWE-1395',
          file: p.file,
          status: 'confirmed',
          package: p,
          advisories: real,
          details: real.map((d) => `${d.id}${d.aliases.length ? ` (${d.aliases.slice(0, 2).join(', ')})` : ''} [${d.severity}] ${d.summary}`).join('\n'),
          verification: {
            explanation: `${exploitText(real)}${exploitText(real) ? ' ' : ''}${worst.id}: ${worst.summary}${real.length > 1 ? ` (+${real.length - 1} more)` : ''}.${p.direct ? '' : ' Pulled in transitively.'}${p.dev ? ' Development dependency.' : ''}`,
            fix: fixes.length ? `Upgrade ${p.name} to ${fixes[fixes.length - 1]} or later.` : 'No fixed version published yet; consider an alternative package.',
          },
        });
      }
    } catch (e) {
      notes.push(`OSV lookup failed: ${e.message}`);
    }
  } else if (isOffline()) notes.push('Offline: vulnerability and registry lookups skipped.');

  // 2. Typosquats (offline)
  for (const d of direct) {
    const target = typosquatOf(d);
    if (target) {
      add({
        id: fingerprint('NMS-DEP-003', d.file, d.name),
        ruleId: 'NMS-DEP-003',
        title: `Possible typosquat: "${d.name}" looks like "${target}"`,
        severity: 'high',
        cwe: 'CWE-1357',
        file: d.file,
        status: 'uncertain',
        package: d,
        verification: { explanation: `"${d.name}" is one edit away from the popular package "${target}". Typosquats are a common way to ship malware.`, fix: `If you meant "${target}", replace it and reinstall.` },
      });
    }
  }

  // 3. Hallucinated or brand-new packages, and versions nobody has had time to look at
  const cooldown = args.cooldown === undefined ? 3 : Math.max(0, Number(args.cooldown) || 0);
  const locked = new Map(pkgs.filter((p) => p.direct || p.ecosystem === 'PyPI').map((p) => [`${p.ecosystem}:${p.name}`, p.version]));
  if (args.checkRegistry !== false && !isOffline() && direct.length) {
    const list = direct.filter((d) => ['npm', 'PyPI'].includes(d.ecosystem)).slice(0, 250);
    log.step(`Checking ${list.length} direct dependenc${list.length === 1 ? 'y' : 'ies'} against the registry`);
    await pool(list, 8, async (d) => {
      try {
        const r = await existsInRegistry(d, locked.get(`${d.ecosystem}:${d.name}`));
        if (!r.exists) {
          add({
            id: fingerprint('NMS-DEP-004', d.file, d.name),
            ruleId: 'NMS-DEP-004',
            title: `"${d.name}" does not exist on ${d.ecosystem === 'npm' ? 'npm' : 'PyPI'}`,
            severity: 'critical',
            cwe: 'CWE-1357',
            file: d.file,
            status: 'confirmed',
            package: d,
            verification: { explanation: `The registry has no package named "${d.name}". This is typical of a dependency invented by an AI assistant. Anyone can register the name and ship code to everyone who installs it (slopsquatting).`, fix: 'Remove it or replace it with the real package you meant.' },
          });
        } else if (r.created && Date.now() - Date.parse(r.created) < 30 * 864e5 && (r.versions || 0) <= 3) {
          add({
            id: fingerprint('NMS-DEP-005', d.file, d.name),
            ruleId: 'NMS-DEP-005',
            title: `"${d.name}" was first published ${Math.round((Date.now() - Date.parse(r.created)) / 864e5)} day(s) ago`,
            severity: 'medium',
            cwe: 'CWE-1357',
            file: d.file,
            status: 'uncertain',
            package: d,
            verification: { explanation: `Brand-new packages with only ${r.versions} version(s) are a common malware and slopsquatting vector.`, fix: 'Check the source repository and maintainer before trusting it.' },
          });
        }
        const age = r.published ? (Date.now() - Date.parse(r.published)) / 864e5 : null;
        if (age !== null && age < cooldown) {
          add({
            id: fingerprint('NMS-DEP-008', d.file, `${d.name}@${locked.get(`${d.ecosystem}:${d.name}`)}`),
            ruleId: 'NMS-DEP-008',
            title: `${d.name}@${locked.get(`${d.ecosystem}:${d.name}`)} was published ${age < 1 ? `${Math.max(1, Math.round(age * 24))} hour(s)` : `${Math.round(age)} day(s)`} ago`,
            severity: 'medium',
            cwe: 'CWE-1357',
            file: d.file,
            status: 'uncertain',
            package: d,
            verification: { explanation: 'Hijacked releases are usually found and removed within hours or a few days. A version this new has not been through that time yet.', fix: `Stay on the previous version for ${cooldown} days unless this one fixes a security problem. npm (min-release-age), pnpm (minimumReleaseAge), uv (exclude-newer) and Dependabot (cooldown) can wait for you.` },
          });
        }
      } catch (e) {
        /* one lookup failing is not fatal */
      }
    });
  }

  // 4. Packages from outside the registry, and license risk
  for (const p of pkgs) {
    if (p.ecosystem === 'npm' && p.resolved && !/^https:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)\//.test(p.resolved) && !p.resolved.startsWith('file:')) {
      add({
        id: fingerprint('NMS-DEP-007', p.file, `${p.name}@${p.resolved}`),
        ruleId: 'NMS-DEP-007',
        title: `${p.name} is installed from outside the npm registry`,
        severity: /^http:/.test(p.resolved) ? 'high' : 'low',
        cwe: 'CWE-829',
        file: p.file,
        status: 'uncertain',
        package: p,
        verification: { explanation: `Resolved from ${p.resolved.replace(/\/\/[^@/]+@/, '//***@')}. ${/^http:/.test(p.resolved) ? 'Plain HTTP can be tampered with in transit.' : 'Make sure the source is trusted and pinned.'}`, fix: 'Install from the registry or pin to a commit hash.' },
      });
    }
    const risk = licenseRisk(p.license);
    if (risk && !p.dev) {
      add({
        id: fingerprint('NMS-DEP-006', p.file, `${p.name}:${p.license}`),
        ruleId: 'NMS-DEP-006',
        title: `${p.name}@${p.version} is licensed ${p.license} (${risk.kind})`,
        severity: risk.severity === 'high' ? 'medium' : 'low',
        file: p.file,
        status: 'confirmed',
        category: 'license',
        package: p,
        verification: { explanation: `${risk.kind} terms may conflict with how you distribute your software.`, fix: 'Check with your legal policy or pick an alternative.' },
      });
    }
  }

  // 5. Code that runs during install, which is where package worms start
  const scripted = [...new Map(pkgs.filter((p) => p.installScript).map((p) => [p.name, p])).values()];
  if (scripted.length) {
    add({
      id: fingerprint('NMS-DEP-009', scripted[0].file, scripted.map((p) => p.name).sort().join(',')),
      ruleId: 'NMS-DEP-009',
      title: `${scripted.length} package(s) run a script when installed`,
      severity: 'info',
      cwe: 'CWE-829',
      file: scripted[0].file,
      status: 'confirmed',
      verification: { explanation: `${scripted.slice(0, 15).map((p) => p.name).join(', ')}${scripted.length > 15 ? ` and ${scripted.length - 15} more` : ''}. Each one can run any code on developer machines and in CI. This finding comes back when the list changes, so a new name stands out.`, fix: 'Set `ignore-scripts=true` in .npmrc and allow the few that need to build (npm: `npm approve-scripts`, pnpm: `onlyBuiltDependencies`).' },
    });
  }

  const sup = suppressedSet(root);
  const kept = findings.filter((f) => !sup.has(f.id)).sort((a, b) => sevRank(b.severity) - sevRank(a.severity) || (b.exploited ? 1 : 0) - (a.exploited ? 1 : 0) || epssOf(b) - epssOf(a));
  if (args.sbom) {
    fs.writeFileSync(path.resolve(String(args.sbom)), JSON.stringify(toCycloneDx(root, pkgs, vulnsByKey), null, 2));
    log.ok(`SBOM written to ${args.sbom}`);
  }
  const run = {
    kind: 'deps',
    tool: { name: 'nemesis', version: pkg.version },
    target: root,
    startedAt,
    finishedAt: new Date().toISOString(),
    model: 'OSV.dev advisory database',
    stats: { packages: pkgs.length, lockfiles: lockfiles.map((l) => l.rel), direct: direct.length },
    findings: kept,
    summary: summarize(kept),
    notes,
  };
  saveRun(root, run);
  log.ok(`${c.bold(kept.length)} dependency finding(s)`);
  return finish(run, args, cfg);
}

const epssOf = (f) => Math.max(0, ...(f.advisories || []).map((a) => a.epss || 0));

function cmpVersion(a, b) {
  const pa = String(a).split(/[.+-]/).map((x) => (isNaN(x) ? x : Number(x)));
  const pb = String(b).split(/[.+-]/).map((x) => (isNaN(x) ? x : Number(x)));
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if (pa[i] === pb[i]) continue;
    if (pa[i] === undefined) return -1;
    if (pb[i] === undefined) return 1;
    return typeof pa[i] === 'number' && typeof pb[i] === 'number' ? pa[i] - pb[i] : String(pa[i]).localeCompare(String(pb[i]));
  }
  return 0;
}
