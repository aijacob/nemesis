import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { findLockfiles, parseLockfile } from '../src/deps/parsers.js';
import { gradleDeclared, parseGradleLock } from '../src/deps/gradle.js';
import { purl } from '../src/deps/sbom.js';
import { tmpdir, cli } from './helpers/util.js';

function project(files) {
  const dir = tmpdir();
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
  return dir;
}
const list = (pkgs) => pkgs.map((p) => `${p.name}@${p.version}${p.dev ? ' dev' : ''}`).sort();

test('gradle.lockfile names every library, with test-only ones marked', () => {
  const text = '# This is a Gradle generated file\ncom.squareup.okhttp3:okhttp:4.9.0=releaseRuntimeClasspath,debugRuntimeClasspath\njunit:junit:4.13.2=testDebugUnitTestRuntimeClasspath,debugUnitTestCompileClasspath\nempty=annotationProcessor\n';
  assert.deepEqual(list(parseGradleLock(text)), ['com.squareup.okhttp3:okhttp@4.9.0', 'junit:junit@4.13.2 dev']);
  const dir = project({ 'app/gradle.lockfile': text, 'buildscript-gradle.lockfile': 'com.android.tools.build:gradle:8.1.0=classpath\n', 'gradle/dependency-locks/runtime.lockfile': 'a.b:c:1.0\n' });
  const found = findLockfiles(dir);
  assert.equal(found.length, 3);
  assert.equal(found.flatMap((f) => parseLockfile(f.abs, f.rel)).every((p) => p.ecosystem === 'Maven' && p.file), true);
});

test('build files in Groovy and Kotlin, in every common way of writing a library', () => {
  const dir = project({
    'gradle.properties': '# versions\nretrofitVersion=2.9.0\norg.gradle.jvmargs=-Xmx2g\n',
    'build.gradle': "buildscript { ext { room_version = '2.5.0' }\n dependencies { classpath 'com.android.tools.build:gradle:7.4.0' } }\n",
    'app/build.gradle': [
      "dependencies {", "  implementation 'com.squareup.okhttp3:okhttp:4.9.0'", '  implementation "androidx.room:room-runtime:$room_version"', '  api("com.squareup.retrofit2:retrofit:${retrofitVersion}")',
      "  implementation group: 'commons-io', name: 'commons-io', version: '2.6'", "  testImplementation 'junit:junit:4.12'", "  // implementation 'old.lib:gone:1.0'", "  /* implementation 'old.lib:gone:2.0' */",
      "  implementation platform('com.google.firebase:firebase-bom:32.0.0')", "  implementation 'com.example:classifier:1.2:linux@aar'", "  implementation 'com.google.firebase:firebase-auth'", "  implementation 'com.example:moving:1.+'", '  implementation "com.example:unknown:$nowhere"', '}', "def home = 'https://example.com/a'", ''].join('\n'),
    'lib/build.gradle.kts': 'val coil = "2.4.0"\ndependencies {\n  implementation("io.coil-kt:coil:$coil")\n  androidTestImplementation("androidx.test:runner:1.5.2")\n  implementation(group = "org.jsoup", name = "jsoup", version = "1.14.1")\n}\n',
  });
  const { pkgs, notes } = gradleDeclared(dir);
  assert.deepEqual(list(pkgs), ['androidx.room:room-runtime@2.5.0', 'androidx.test:runner@1.5.2 dev', 'com.android.tools.build:gradle@7.4.0 dev', 'com.example:classifier@1.2', 'com.google.firebase:firebase-bom@32.0.0', 'com.squareup.okhttp3:okhttp@4.9.0', 'com.squareup.retrofit2:retrofit@2.9.0', 'commons-io:commons-io@2.6', 'io.coil-kt:coil@2.4.0', 'junit:junit@4.12 dev', 'org.jsoup:jsoup@1.14.1']);
  assert.match(notes.join('\n'), /no lockfile/);
  assert.match(notes.join('\n'), /com\.example:moving:1\.\+/);
});

test('a name with two values is left out instead of guessed', () => {
  const dir = project({ 'a/build.gradle': "def v = '1.0'\ndependencies { implementation \"x.y:z:$v\" }\n", 'b/build.gradle': "def v = '2.0'\n" });
  assert.deepEqual(gradleDeclared(dir).pkgs, []);
});

test('version catalogs', () => {
  const dir = project({
    'build.gradle.kts': 'plugins { }\n',
    'gradle/libs.versions.toml': '[versions]\nokhttp = "4.9.0" # pinned\nkotlin = { strictly = "1.9.0" }\n\n[libraries]\n# old = "a.b:c:1"\nokhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }\nstdlib = { group = "org.jetbrains.kotlin", name = "kotlin-stdlib", version.ref = "kotlin" }\njsoup = "org.jsoup:jsoup:1.14.1"\ngson = { module = "com.google.code.gson:gson", version = "2.8.5" }\nbommed = { module = "androidx.compose.ui:ui" }\n\n[plugins]\nandroid = { id = "com.android.application", version = "8.1.0" }\n',
  });
  assert.deepEqual(list(gradleDeclared(dir).pkgs), ['com.google.code.gson:gson@2.8.5', 'com.squareup.okhttp3:okhttp@4.9.0', 'org.jetbrains.kotlin:kotlin-stdlib@1.9.0', 'org.jsoup:jsoup@1.14.1']);
});

test('a lockfile wins over the build file and learns what is direct', () => {
  const dir = project({ 'build.gradle': "dependencies { implementation 'a.b:c:1.0'\n implementation 'd.e:f:2.0' }\n" });
  const locked = parseGradleLock('a.b:c:1.1=runtimeClasspath\n');
  const { pkgs, notes } = gradleDeclared(dir, {}, locked);
  assert.equal(locked[0].direct, true);
  assert.deepEqual(list(pkgs), ['d.e:f@2.0']);
  assert.deepEqual(notes, []);
});

test('a hostile build file does not slow the reader down', () => {
  for (const bit of ['a', ' ', '"', "'a", 'a ', 'group: ', 'implementation "', 'a=', '/*', '//', 'x:y:', '"a:b:', '[']) {
    const dir = project({ 'build.gradle': bit.repeat(Math.floor(900000 / bit.length)), 'gradle.properties': bit.repeat(Math.floor(900000 / bit.length)), 'gradle/libs.versions.toml': `[libraries]\n${bit.repeat(Math.floor(900000 / bit.length))}` });
    const t = Date.now();
    gradleDeclared(dir);
    assert.ok(Date.now() - t < 5000, `${JSON.stringify(bit)} took ${Date.now() - t} ms`);
  }
});

test('Maven package URLs, and the SBOM of an Android project', () => {
  assert.equal(purl({ name: 'com.squareup.okhttp3:okhttp', version: '4.9.0', ecosystem: 'Maven' }), 'pkg:maven/com.squareup.okhttp3/okhttp@4.9.0');
  const dir = project({ 'app/build.gradle.kts': 'dependencies { implementation("com.squareup.okhttp3:okhttp:4.9.0") }\n' });
  const r = cli(['deps', dir, '--offline', '--sbom', path.join(dir, 'sbom.json')]);
  assert.equal(r.code, 0, r.stderr);
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'sbom.json'), 'utf8')).components[0].purl, 'pkg:maven/com.squareup.okhttp3/okhttp@4.9.0');
});
