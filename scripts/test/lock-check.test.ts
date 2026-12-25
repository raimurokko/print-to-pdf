/**
 * What: Tests the lock file check with small lock files, one fault each.
 * Why: Each rule must be shown to stop what it is meant to stop.
 * Security/quality: No test asks the real registry; answers are made up or
 *   come from a small server on this computer. Package names are made up.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type RequestListener } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { lockFindings, lockNameFindings, lockOf, manifestFindings, npmrcFindings, registryLookup, REGISTRY, type Published } from '../lock-check.ts';
import { gitEnv, gitIn, makeRepo, put } from './support/repo.ts';

const NOW = new Date('2026-01-31T12:00:00Z');
const SUM = `sha512-${'A'.repeat(86)}==`;
const OLD: Published = { at: '2026-01-01T00:00:00Z', installScript: false, integrity: SUM, bundles: false };

/** A well-formed entry of a lock file, with changes. */
function entry(name: string, version: string, changes: Record<string, unknown> = {}): Record<string, unknown> {
  return { version, resolved: `${REGISTRY}${name}/-/${name.split('/').pop()}-${version}.tgz`, integrity: SUM, ...changes };
}

/** A lock file with one workspace and these packages. */
function lockWith(packages: Record<string, unknown>, version = 3): string {
  return exact({ lockfileVersion: version, packages: { '': { name: 'made-up' }, 'packages/one': { version: '1.0.0' }, 'node_modules/one': { resolved: 'packages/one', link: true }, ...packages } });
}

/** Text in the form npm writes. */
function exact(value: unknown): string {
  return `${JSON.stringify(value, null, 2)}\n`;
}

const BASE = lockWith({ 'node_modules/alpha': entry('alpha', '1.0.0'), 'node_modules/@made/up': entry('@made/up', '2.0.0', { hasInstallScript: true }) });

/** Findings for one changed package, compared with BASE. */
function findingsFor(path: string, changed: Record<string, unknown>, published: Published = OLD): Promise<string[]> {
  return lockFindings({ lock: lockWith({ [path]: changed }), base: BASE, lookup: () => Promise.resolve(published), now: NOW });
}

test('an unchanged lock file passes without asking the registry', async () => {
  const lookup = (): Promise<Published> => Promise.reject(new Error('asked'));
  assert.deepEqual(await lockFindings({ lock: BASE, base: BASE, lookup, now: NOW }), []);
  await assert.rejects(lockFindings({ lock: BASE, base: undefined, lookup, now: NOW }), /asked/u);
});

test('new and changed packages must be at least 7 days old', async () => {
  assert.deepEqual(await findingsFor('node_modules/alpha', entry('alpha', '1.0.1'), { ...OLD, at: '2026-01-24T12:00:00Z' }), []);
  for (const at of ['2026-01-24T12:00:01Z', '2027-01-01T00:00:00Z', 'soon', undefined]) {
    const found = await findingsFor('node_modules/alpha', entry('alpha', '1.0.1'), { ...OLD, at });
    assert.equal(found.length, 1, String(at));
    assert.match(found[0] ?? '', /alpha 1\.0\.1 is not yet 7 days old/u);
  }
});

test('a changed checksum alone makes a package a changed one', async () => {
  const integrity = `sha512-${'B'.repeat(86)}==`;
  assert.equal((await findingsFor('node_modules/alpha', entry('alpha', '1.0.0', { integrity }), { ...OLD, integrity, at: undefined })).length, 1);
});

test('the checksum of a new or changed package must be the one the registry gives', async () => {
  const other = `sha512-${'B'.repeat(86)}==`;
  for (const integrity of [other, undefined, '', `${SUM}x`]) {
    assert.deepEqual(await findingsFor('node_modules/alpha', entry('alpha', '1.0.1'), { ...OLD, integrity }), ['node_modules/alpha: the checksum of alpha 1.0.1 is not the one the registry gives'], integrity);
  }
  assert.deepEqual(await findingsFor('node_modules/alpha', entry('alpha', '1.0.1'), { ...OLD, integrity: `${other} ${SUM}` }), []);
});

test('a new or changed package may not hold others inside it', async () => {
  assert.deepEqual(await findingsFor('node_modules/alpha', entry('alpha', '1.0.1'), { ...OLD, bundles: true }), ['node_modules/alpha: alpha 1.0.1 holds other packages inside it']);
});

test('every package must come from the npm registry', async () => {
  for (const resolved of ['https://registry.example.org/alpha/-/alpha-1.0.0.tgz', 'http://registry.npmjs.org/alpha/-/alpha-1.0.0.tgz', 'https://registry.npmjs.org.example.org/alpha/-/alpha-1.0.0.tgz', 'git+ssh://git@example.org/alpha.git#abc', 'file:../alpha', undefined]) {
    const found = await findingsFor('node_modules/alpha', entry('alpha', '1.0.0', { resolved }));
    assert.deepEqual(found, [`node_modules/alpha: does not come from ${REGISTRY}`], resolved);
  }
});

test('the address must belong to the package and version the entry names', async () => {
  for (const [path, changes] of [
    ['node_modules/alpha', { resolved: `${REGISTRY}beta/-/beta-1.0.0.tgz` }],
    ['node_modules/alpha', { version: '0.9.0' }],
    ['node_modules/gamma/node_modules/beta', {}],
  ] as const) {
    assert.deepEqual(await findingsFor(path, entry('alpha', '1.0.0', changes)), [`${path}: name or version does not match the address it comes from`]);
  }
  // Another name for a package would need a version that is not a plain one.
  assert.equal((await findingsFor('node_modules/other-name', entry('alpha', '1.0.0', { name: 'alpha' }))).length, 1);
  assert.equal((await findingsFor('node_modules/alpha', entry('alpha', '1.0.0', { name: 'beta' }))).length, 1);
});

test('links may only lead to workspaces of this repository', async () => {
  assert.equal((await findingsFor('node_modules/alpha', { resolved: '../elsewhere', link: true })).length, 1);
  assert.equal((await findingsFor('node_modules/alpha', { link: true })).length, 1);
  assert.equal((await findingsFor('vendor/alpha', { version: '1.0.0' })).length, 1);
  assert.equal((await findingsFor('packages/two', entry('alpha', '1.0.0'))).length, 1);
});

test('every package needs a SHA-512 checksum', async () => {
  for (const integrity of [undefined, '', 'sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=', 'sha512-AAAA']) {
    assert.deepEqual(await findingsFor('node_modules/alpha', entry('alpha', '1.0.0', { integrity })), ['node_modules/alpha: no SHA-512 checksum']);
  }
});

test('a new install script is refused, whether the lock file admits it or not', async () => {
  assert.match((await findingsFor('node_modules/alpha', entry('alpha', '1.0.1', { hasInstallScript: true }))).join(), /new install script/u);
  assert.match((await findingsFor('node_modules/alpha', entry('alpha', '1.0.1'), { ...OLD, installScript: true })).join(), /new install script/u);
  assert.deepEqual(await findingsFor('node_modules/@made/up', entry('@made/up', '2.0.1', { hasInstallScript: true }), { ...OLD, installScript: true }), []);
});

test('only lock files of version 3 are read, before and after', async () => {
  for (const [lock, base] of [[lockWith({}, 2), BASE], [BASE, lockWith({}, 1)], [BASE, '{}'], ['null', BASE]] as const) {
    await assert.rejects(lockFindings({ lock, base, lookup: () => Promise.resolve(OLD), now: NOW }), /not a lock file of version 3/u);
  }
});

test('a lock file that is not in the exact form npm writes is refused, before and after', async () => {
  const lookup = (): Promise<Published> => Promise.resolve(OLD);
  const marked = ['<', '=', '>', '|'].map((c) => lockWith({ 'node_modules/alpha': entry('alpha', '1.0.0', { license: c.repeat(7) }) }));
  const twice = BASE.replace('"version": "2.0.0",', '"version": "1.0.0",\n      "version": "2.0.0",');
  assert.notEqual(twice, BASE);
  for (const [text, reason] of [...marked.map((m) => [m, /marks of an unfinished merge/u] as const), ...[twice, JSON.stringify(JSON.parse(BASE)), BASE.replaceAll('\n', '\r\n'), `${BASE}\n`].map((m) => [m, /not in the exact form/u] as const)]) {
    await assert.rejects(lockFindings({ lock: text, base: BASE, lookup, now: NOW }), reason);
    await assert.rejects(lockFindings({ lock: BASE, base: text, lookup, now: NOW }), reason);
  }
});

const PLAIN = ['1.2.3', '^1.2.3', '~1.2', '>=1 <2', '1.x', '*', '1.0.0 - 2.0.0', '^1.0.0 || ^2.0.0', '1.0.0-beta.1', '1.0.0+b.1', '>= 2.1.2 < 3.0.0', '>= 2', '1||2', '1.0.0||  ^2', 'v1.0.0', '^v1.2', '>=1  <2', '1.X.X', '1.2.*', '1.0.0-a-b.0+c-d', '1.0.0-tgz'];
const NOT_PLAIN = ['https://example.org/a.tgz', `${REGISTRY}alpha/-/alpha-1.0.0.tgz`, 'file:../a', '../a', 'link:a', 'npm:beta@1.0.0', 'someone/a', 'github:someone/a', 'git+ssh://git@example.org/a.git', 'workspace:*', 'latest', '$alpha', '1.0.0-a.tgz', '1.0.0-a.tar.gz', '1.0.0-a.TAR', '1.0.0-a.Tar.GZ', '1.0.0 || 1.0.0-a.tgz', '1.0.0-a/b', '1.0.0+a/b', '1.0.0-a_b', '1.0.0-..', '1.0.0-a..b', '1.0.0-', '1.0-beta', '1.x.0', '1.2.x.x', '1.x-beta', '9'.repeat(16), `1.0.0-${'a'.repeat(251)}`, '1.0.0-\u212a', '1.0.0\n', '1.0.0\u00a0|| 2', ' ', '||', 1, null];

test('lock file entries may only ask for plain versions', async () => {
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    assert.deepEqual(await findingsFor('node_modules/alpha', entry('alpha', '1.0.0', { [field]: Object.fromEntries(PLAIN.map((v, i) => [`p${i}`, v])) })), [], field);
    for (const value of NOT_PLAIN) assert.deepEqual(await findingsFor('node_modules/alpha', entry('alpha', '1.0.0', { [field]: { beta: value } })), [`node_modules/alpha: ${field} > beta: only plain versions are allowed`], `${field} ${value}`);
    // Some published packages leave a version empty; nothing here may.
    assert.deepEqual(await findingsFor('node_modules/alpha', entry('alpha', '1.0.0', { [field]: { beta: '' } })), [], field);
    for (const value of ['file:a', '']) {
      assert.equal((await findingsFor('packages/one', { version: '1.0.0', [field]: { beta: value } })).length, 1, field);
      assert.equal((await findingsFor('', { [field]: { beta: value } })).length, 1, field);
      assert.equal((await findingsFor('node_modules/one', { resolved: 'packages/one', link: true, [field]: { beta: value } })).length, 1, field);
    }
    assert.equal((await findingsFor('node_modules/alpha', entry('alpha', '1.0.0', { [field]: ['beta'] }))).length, 1, field);
  }
});

test('a package.json may only ask for plain versions, also in overrides', () => {
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies', 'overrides']) {
    assert.deepEqual(manifestFindings('package.json', JSON.stringify({ [field]: Object.fromEntries(PLAIN.map((v, i) => [`p${i}`, v])) })), [], field);
    for (const value of [...NOT_PLAIN, '']) assert.equal(manifestFindings('package.json', JSON.stringify({ [field]: { beta: value } })).length, 1, `${field} ${value}`);
  }
  assert.deepEqual(manifestFindings('package.json', '{"overrides":{"a":{".":"1.0.0","b":{"c":"file:c"}}}}'), ['package.json: overrides > a > b > c: only plain versions are allowed']);
  assert.equal(manifestFindings('package.json', '{"dependencies":{"a":{"b":"1.0.0"}}}').length, 1);
  assert.equal(manifestFindings('package.json', 'null').length, 1);
});

test('long versions are read quickly', () => {
  const started = performance.now();
  for (const part of [' ', '1 ', '1.', '1||', '1 || ', '1 - ', '>= ', '-', 'a-', 'a.', '.tar', '1.0.0-a ']) {
    for (const text of [part.repeat(50_000), `1.0.0-${part.repeat(50_000)}!`, `1${part.repeat(50_000)}!`, `1.0.0${part.repeat(40)}!`]) manifestFindings('package.json', JSON.stringify({ dependencies: { alpha: text } }));
  }
  assert.ok(performance.now() - started < 5000);
});

test('an entry of the lock file may only have known fields', async () => {
  for (const field of ['hasShrinkwrap', '_hasShrinkwrap', 'inBundle', 'bundleDependencies', '_resolved', 'made-up']) {
    for (const value of [true, false]) assert.deepEqual(await findingsFor('node_modules/alpha', entry('alpha', '1.0.0', { [field]: value })), [`node_modules/alpha: field "${field}" is not on the list`]);
    assert.deepEqual(await findingsFor('packages/one', { version: '1.0.0', [field]: true }), [`packages/one: field "${field}" is not on the list`]);
  }
  // Written as text: in a script this name would set the prototype.
  const lock = lockWith({ 'node_modules/alpha': entry('alpha', '1.0.0', { x: {} }) }).replace('"x"', '"__proto__"');
  assert.deepEqual(await lockFindings({ lock, base: BASE, lookup: () => Promise.resolve(OLD), now: NOW }), ['node_modules/alpha: field "__proto__" is not on the list']);
  assert.deepEqual(await findingsFor('node_modules/alpha', entry('alpha', '1.0.0', { license: 'MIT', engines: { node: '>=1' }, os: ['linux'], cpu: ['x64'], libc: ['musl'], dev: true, optional: true, devOptional: true, peer: true, bin: { a: 'a.js' }, funding: {}, deprecated: 'x', peerDependenciesMeta: {} })), []);
});

test('no file may take the place of the lock file, in any spelling', () => {
  for (const file of ['npm-shrinkwrap.json', 'NPM-Shrinkwrap.json', 'packages/one/npm-shrinkwrap.JSON', 'npm-\u017fhrinkwrap.json', 'Package-Lock.json', 'package-loc\u212a.json']) {
    assert.deepEqual(lockNameFindings(['package.json', file]), [`${file}: npm could read it in place of package-lock.json`]);
  }
  assert.deepEqual(lockNameFindings(['package-lock.json', 'package.json', 'docs/npm-shrinkwrap.json.md', '']), []);
});

test('every changed package is asked about', async () => {
  const many = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`node_modules/p${i}`, entry(`p${i}`, '1.0.0')]));
  const found = await lockFindings({ lock: lockWith(many), base: BASE, lookup: () => Promise.resolve({ ...OLD, at: undefined }), now: NOW });
  assert.equal(found.length, 20);
});

test('.npmrc holds all settings and no others', () => {
  const good = 'ignore-scripts=true\nmin-release-age=7\nallow-directory=root\nallow-file=none\nallow-git=none\nallow-remote=none\n';
  for (const line of good.trim().split('\n')) assert.deepEqual(npmrcFindings(good.replace(`${line}\n`, '')), [`.npmrc: "${line}" is missing`]);
  for (const value of ['none', 'all']) assert.equal(npmrcFindings(good.replace('allow-directory=root', `allow-directory=${value}`)).length, 2, value);
  assert.deepEqual(npmrcFindings(`# note\r\n${good}`), []);
  assert.deepEqual(npmrcFindings(readFileSync(new URL('../../.npmrc', import.meta.url), 'utf8')), []);
  assert.equal(npmrcFindings(`# note\rregistry=https://registry.example.org/\n${good}`).length, 1);
  assert.equal(npmrcFindings(`${good}registry=https://registry.example.org/\n`).length, 1);
  assert.equal(npmrcFindings(`${good}ignore-scripts=false\n`).length, 1);
  // Settings after a section name do not count for npm.
  assert.equal(npmrcFindings(`[x]\n${good}`).length, 1);
});

/** Starts a server on this computer that stands in for the registry. */
async function server(t: TestContext, answer: RequestListener): Promise<string> {
  const s = createServer(answer);
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => {
    s.closeAllConnections();
    s.close();
  });
  return `http://127.0.0.1:${(s.address() as AddressInfo).port}/`;
}

test('the registry is asked once per package; age and scripts come from its answer', async (t) => {
  const asked: string[] = [];
  const url = await server(t, (request, response) => {
    asked.push(request.url ?? '');
    response.end(JSON.stringify({ time: { '1.0.0': '2026-01-01T00:00:00Z', '1.0.1': '2026-01-02T00:00:00Z', '1.0.2': '2026-01-03T00:00:00Z', '0.1.0': '2026-01-03T00:00:00Z' }, versions: { '1.0.0': { dist: { integrity: SUM }, bundleDependencies: [], bundledDependencies: false }, '1.0.1': { scripts: { postinstall: 'x' } }, '1.0.2': { gypfile: true, scripts: { test: 'x' } }, '1.0.3': { scripts: { preinstall: 'x' } }, '1.0.4': { scripts: { install: 'x' } } } }));
  });
  const lookup = registryLookup(url);
  assert.deepEqual(await lookup('@made/up', '1.0.0'), OLD);
  assert.deepEqual(await lookup('@made/up', '1.0.1'), { at: '2026-01-02T00:00:00Z', installScript: true, integrity: undefined, bundles: false });
  for (const version of ['1.0.2', '1.0.3', '1.0.4']) assert.equal((await lookup('@made/up', version)).installScript, true, version);
  // Withdrawn versions keep their time but are no longer there.
  assert.equal((await lookup('@made/up', '0.1.0')).at, undefined);
  assert.deepEqual(asked, ['/@made%2fup']);
});

test('bundled packages are read from the answer of the registry, under both names', async (t) => {
  const values = [['alpha'], true, { alpha: '1.0.0' }];
  const versions = Object.fromEntries(['bundleDependencies', 'bundledDependencies'].flatMap((field, i) => values.map((value, j) => [`${i}.${j}.0`, { [field]: value }])));
  const lookup = registryLookup(await server(t, (_, response) => response.end(JSON.stringify({ time: {}, versions }))));
  assert.equal(Object.keys(versions).length, 6);
  for (const version of Object.keys(versions)) assert.equal((await lookup('alpha', version)).bundles, true, version);
});

test('a registry that gives no usable answer is an error', async (t) => {
  const answers: RequestListener[] = [
    (_, response) => response.writeHead(503).end('{}'),
    // The new address would give a good answer; it must not be asked.
    (request, response) => (request.url === '/other' ? response.end(JSON.stringify({ time: { '1.0.1': OLD.at }, versions: { '1.0.1': {} } })) : response.writeHead(302, { location: '/other' }).end()),
    (_, response) => response.end('not json'),
    (request) => request.socket.destroy(),
    () => {},
  ];
  for (const answer of answers) {
    const lookup = registryLookup(await server(t, answer), 500);
    const lock = lockWith({ 'node_modules/alpha': entry('alpha', '1.0.1') });
    await assert.rejects(lockFindings({ lock, base: BASE, lookup, now: NOW }), /No usable answer from the registry about alpha/u);
  }
});

test('the state before is read from git; a missing one is an error', (t) => {
  const root = makeRepo((f) => t.after(f), [{ add: { 'a.txt': 'a' } }, { add: { 'package-lock.json': BASE } }, { add: { 'package-lock.json': '{}' } }]);
  assert.equal(lockOf(root, 'HEAD^'), BASE);
  assert.throws(() => lockOf(root, 'HEAD~2'));
  assert.throws(() => lockOf(root, '0'.repeat(40)));
});

test('the command ends with 0 only after a finished check without findings', (t) => {
  const root = makeRepo((f) => t.after(f), [{ add: { 'a.txt': 'a' } }, { add: { 'package-lock.json': BASE } }]);
  mkdirSync(join(root, 'scripts'));
  copyFileSync(fileURLToPath(new URL('../lock-check.ts', import.meta.url)), join(root, 'scripts', 'lock-check.ts'));
  const script = join(root, 'scripts', 'lock-check.ts');
  const start = (...args: string[]) => spawnSync(process.execPath, [script, ...args], { env: gitEnv(root), encoding: 'utf8' });
  const run = (...args: string[]): number | null => start(...args).status;
  put(root, 'package-lock.json', BASE);
  assert.equal(run('--base', 'HEAD'), 1, 'no .npmrc');
  copyFileSync(fileURLToPath(new URL('../../.npmrc', import.meta.url)), join(root, '.npmrc'));
  assert.equal(run('--base', 'HEAD'), 0);
  assert.equal(run('--base', 'HEAD^'), 1, 'no lock file before');
  assert.equal(run('--base', ''), 2);
  assert.equal(run('--base'), 2);
  assert.equal(run(), 2);
  put(root, 'package-lock.json', lockWith({ 'node_modules/alpha': entry('alpha', '1.0.0', { integrity: undefined }) }));
  assert.equal(run('--base', 'HEAD'), 1, 'no checksum');
  // Names are not printed raw.
  put(root, 'package-lock.json', lockWith({ 'node_modules/al\u202epha': {} }));
  const { stderr } = start('--base', 'HEAD');
  assert.ok(stderr.includes('al\\u{202e}pha') && !stderr.includes('\u202e'), stderr);
  // With --all, no state before is read; the first commit has no lock file.
  put(root, 'package-lock.json', lockWith({}));
  const last = gitIn(root, 'rev-parse', 'HEAD');
  gitIn(root, 'update-ref', 'HEAD', 'HEAD^');
  assert.equal(run('--all'), 0, 'all, none before');
  gitIn(root, 'update-ref', 'HEAD', last);
  put(root, 'package-lock.json', BASE);
  put(root, 'npm-shrinkwrap.json', BASE);
  assert.equal(run('--base', 'HEAD'), 1, 'shrinkwrap file');
  rmSync(join(root, 'npm-shrinkwrap.json'));
  // Known to git under another spelling, whatever the file system shows.
  gitIn(root, 'update-index', '--add', '--cacheinfo', `100644,${gitIn(root, 'rev-parse', 'HEAD:package-lock.json')},NPM-Shrinkwrap.json`);
  assert.equal(run('--base', 'HEAD'), 1, 'shrinkwrap file in another spelling');
  gitIn(root, 'rm', '--quiet', '--cached', 'NPM-Shrinkwrap.json');
  mkdirSync(join(root, 'elsewhere'));
  put(root, 'elsewhere/Package.json', '{"dependencies":{"alpha":"1.0.0"}}');
  gitIn(root, 'add', 'elsewhere');
  assert.equal(run('--base', 'HEAD'), 0, 'plain version');
  put(root, 'elsewhere/Package.json', '{"dependencies":{"alpha":"file:a"}}');
  assert.equal(run('--base', 'HEAD'), 1, 'package.json that asks for a file');
  rmSync(join(root, 'elsewhere'), { recursive: true });
  gitIn(root, 'rm', '--quiet', '--cached', 'elsewhere/Package.json');
  assert.equal(run('--base', 'HEAD'), 0);
  // As in a version of Node that does not know the value.
  writeFileSync(script, readFileSync(script, 'utf8').replaceAll('import.meta.main', 'undefined'));
  assert.equal(run('--base', 'HEAD'), 1, 'old version of Node');
});
