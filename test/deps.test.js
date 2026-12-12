import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { parseLockfile, findLockfiles, directDependencies, parseRequirements } from '../src/deps/parsers.js';
import { typosquatOf, cvssScore, licenseRisk, damerau, severityOf } from '../src/deps/checks.js';
import { purl, toCycloneDx } from '../src/deps/sbom.js';
import { FIXTURE, tmpdir, cli } from './helpers/util.js';

function write(dir, name, text) {
  fs.writeFileSync(path.join(dir, name), text);
  return parseLockfile(path.join(dir, name), name);
}

test('npm lockfile v3 with direct, nested and dev packages', () => {
  const pkgs = parseLockfile(path.join(FIXTURE, 'package-lock.json'), 'package-lock.json');
  const lodash = pkgs.find((p) => p.name === 'lodash');
  assert.equal(lodash.version, '4.17.15');
  assert.equal(lodash.direct, true);
  assert.equal(pkgs.find((p) => p.name === 'minimist').dev, true);
});

test('yarn, pnpm, poetry, cargo, go.sum, composer, Gemfile and Pipfile lockfiles', () => {
  const d = tmpdir();
  assert.deepEqual(write(d, 'yarn.lock', '# yarn\n\n"lodash@^4.17.0", lodash@^4.17.15:\n  version "4.17.21"\n  resolved "x"\n\n"@babel/core@^7.0.0":\n  version "7.24.0"\n').map((p) => `${p.name}@${p.version}`).sort(), ['@babel/core@7.24.0', 'lodash@4.17.21']);
  assert.ok(write(d, 'pnpm-lock.yaml', "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4\n        version: 4.17.21\n\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: x}\n  '@types/node@20.11.0':\n    resolution: {integrity: y}\n").some((p) => p.name === '@types/node' && p.version === '20.11.0'));
  assert.equal(write(d, 'poetry.lock', '[[package]]\nname = "django"\nversion = "3.2.0"\n\n[[package]]\nname = "requests"\nversion = "2.31.0"\n').length, 2);
  assert.deepEqual(write(d, 'Cargo.lock', 'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.190"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n[[package]]\nname = "myapp"\nversion = "0.1.0"\n').map((p) => p.name), ['serde']);
  assert.equal(write(d, 'go.sum', 'github.com/gin-gonic/gin v1.9.0 h1:abc=\ngithub.com/gin-gonic/gin v1.9.0/go.mod h1:def=\n')[0].version, 'v1.9.0');
  assert.equal(write(d, 'composer.lock', JSON.stringify({ packages: [{ name: 'guzzlehttp/guzzle', version: 'v7.4.0', license: ['MIT'] }] }))[0].version, '7.4.0');
  assert.equal(write(d, 'Gemfile.lock', 'GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.4)\n      actionpack (= 7.0.4)\n    rack (2.2.6)\n\nPLATFORMS\n').length, 2);
  assert.equal(write(d, 'Pipfile.lock', JSON.stringify({ default: { flask: { version: '==2.0.0' } }, develop: {} }))[0].version, '2.0.0');
});

test('requirements.txt keeps pinned versions only', () => {
  const p = parseRequirements('flask==2.0.1\nrequests>=2\n# comment\n-r other.txt\nuvicorn[standard]==0.23.0\n');
  assert.deepEqual(p.map((x) => [x.name, x.version]), [['flask', '2.0.1'], ['requests', undefined], ['uvicorn', '0.23.0']]);
});

test('lockfiles are discovered and direct dependencies read from manifests', () => {
  const lfs = findLockfiles(FIXTURE, { includeTests: true }).map((f) => f.rel).sort();
  assert.deepEqual(lfs, ['package-lock.json', 'requirements.txt']);
  const direct = directDependencies(FIXTURE).map((d) => d.name);
  assert.ok(direct.includes('expresss') && direct.includes('reqeusts'));
});

test('typosquat detection', () => {
  assert.equal(typosquatOf({ name: 'expresss', ecosystem: 'npm' }), 'express');
  assert.equal(typosquatOf({ name: 'reqeusts', ecosystem: 'PyPI' }), 'requests');
  assert.equal(typosquatOf({ name: 'lodahs', ecosystem: 'npm' }), 'lodash');
  assert.equal(typosquatOf({ name: 'express', ecosystem: 'npm' }), null);
  assert.equal(typosquatOf({ name: 'my-internal-lib', ecosystem: 'npm' }), null);
  assert.equal(damerau('ab', 'ba'), 1);
});

test('CVSS v3 base score and severity mapping', () => {
  assert.equal(cvssScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
  assert.equal(cvssScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 6.1);
  assert.equal(severityOf({ id: 'MAL-2024-1' }), 'critical');
  assert.equal(severityOf({ id: 'GHSA-x', database_specific: { severity: 'MODERATE' } }), 'medium');
});

test('license risk', () => {
  assert.equal(licenseRisk('MIT'), null);
  assert.equal(licenseRisk('AGPL-3.0').kind, 'strong copyleft');
  assert.equal(licenseRisk('(MIT OR GPL-3.0)'), null);
  assert.equal(licenseRisk('BUSL-1.1').severity, 'high');
});

test('package URLs and CycloneDX SBOM', () => {
  assert.equal(purl({ name: '@babel/core', version: '7.0.0', ecosystem: 'npm' }), 'pkg:npm/%40babel/core@7.0.0');
  assert.equal(purl({ name: 'Django_REST', version: '1', ecosystem: 'PyPI' }), 'pkg:pypi/django-rest@1');
  assert.equal(purl({ name: 'github.com/gin-gonic/gin', version: 'v1.9.0', ecosystem: 'Go' }), 'pkg:golang/github.com/gin-gonic/gin@v1.9.0');
  const bom = toCycloneDx('/x/app', [{ name: 'lodash', version: '4.17.15', ecosystem: 'npm', file: 'package-lock.json', license: 'MIT' }]);
  assert.equal(bom.bomFormat, 'CycloneDX');
  assert.equal(bom.specVersion, '1.5');
  assert.equal(bom.components[0].purl, 'pkg:npm/lodash@4.17.15');
});

test('deps --offline still reports typosquats and writes an SBOM', () => {
  const out = path.join(tmpdir(), 'sbom.json');
  const r = cli(['deps', FIXTURE, '--offline', '--include-tests', '--format', 'json', '--fail-on', 'none', '--quiet', '--sbom', out]);
  assert.equal(r.code, 0, r.stderr);
  const run = JSON.parse(r.stdout);
  assert.ok(run.findings.some((f) => f.ruleId === 'NMS-DEP-003' && f.title.includes('expresss')));
  assert.ok(JSON.parse(fs.readFileSync(out, 'utf8')).components.length >= 4);
});
