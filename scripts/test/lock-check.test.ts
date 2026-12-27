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
import { lockFindings, lockNameFindings, lockOf, LOWERED, manifestFindings, npmrcFindings, registryLookup, REGISTRY, type Published } from '../lock-check.ts';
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

test('a link must have the name of the workspace it leads to', async () => {
  const named = { 'packages/two': { name: '@made/two', version: '1.0.0' } };
  const unnamed = { 'packages/two': { version: '1.0.0' } };
  for (const [workspace, name, good] of [[named, '@made/two', true], [named, 'two', false], [named, 'alpha', false], [unnamed, 'two', true], [unnamed, '@made/two', false], [unnamed, 'alpha', false]] as const) {
    const lock = lockWith({ ...workspace, [`node_modules/${name}`]: { resolved: 'packages/two', link: true } });
    const found = await lockFindings({ lock, base: BASE, lookup: () => Promise.resolve(OLD), now: NOW });
    assert.equal(found.length, good ? 0 : 1, `${name}: ${found.join()}`);
    assert.ok(good || found[0]?.startsWith(`node_modules/${name}: `), found[0]);
  }
});

test('an entry may only be at a place where npm installs to', async () => {
  const bad = [
    './node_modules/hash', 'x/../node_modules/hash', '/node_modules/hash', 'node_modules//hash', 'node_modules/./hash', 'node_modules/hash/', 'node_modules/x\\..\\hash',
    'packages/node_modules/hash', 'packages/one/lib/node_modules/hash', 'packages/one//node_modules/hash', 'packages/one/../../node_modules/hash', 'vendor/node_modules/hash',
    'node_modules/@made/node_modules/hash', 'node_modules/cipher//node_modules/hash', 'node_modules/cipher/lib/node_modules/hash',
    'node_modules/node_modules', 'node_modules/node_modules/hash', 'node_modules/cipher/node_modules/node_modules', 'node_modules/..',
  ];
  for (const path of bad) {
    const name = path.slice(path.lastIndexOf('/') + 1) || 'hash';
    // One finding, whatever else is wrong with the entry.
    for (const at of [entry(name, '1.0.0'), { resolved: 'packages/one', link: true }, { 'made-up': true, dependencies: { beta: 'file:b' } }]) {
      assert.deepEqual(await findingsFor(path, at), [`${path}: not a place npm installs to`]);
    }
  }
  const good = ['hash', '@made/hash', 'Hash.js-2_x', 'node_modules-tool', 'cipher/node_modules/hash', '@made/cipher/node_modules/@made/hash', 'a/node_modules/b/node_modules/c'];
  for (const path of good.flatMap((g) => [`node_modules/${g}`, `packages/one/node_modules/${g}`])) {
    assert.deepEqual(await findingsFor(path, entry(path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length), '1.0.0')), [], path);
  }
  assert.deepEqual(await findingsFor('packages/one/node_modules/one', { resolved: 'packages/one', link: true }), []);
  assert.deepEqual(await findingsFor('vendor/alpha', { version: '1.0.0' }), ['vendor/alpha: not a workspace of this repository']);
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
    assert.deepEqual(await findingsFor('node_modules/alpha', entry('alpha', '1.0.1', { [field]: Object.fromEntries(PLAIN.map((v, i) => [`p${i}`, v])) })), [], field);
    for (const value of NOT_PLAIN) assert.deepEqual(await findingsFor('node_modules/alpha', entry('alpha', '1.0.1', { [field]: { beta: value } })), [`node_modules/alpha: ${field} > beta: only plain versions are allowed`], `${field} ${value}`);
    // Some published packages leave a version empty; nothing here may.
    assert.deepEqual(await findingsFor('node_modules/alpha', entry('alpha', '1.0.1', { [field]: { beta: '' } })), [], field);
    for (const value of ['file:a', '']) {
      assert.equal((await findingsFor('packages/one', { version: '1.0.0', [field]: { beta: value } })).length, 1, field);
      assert.equal((await findingsFor('', { [field]: { beta: value } })).length, 1, field);
      assert.equal((await findingsFor('node_modules/one', { resolved: 'packages/one', link: true, [field]: { beta: value } })).length, 1, field);
    }
    assert.equal((await findingsFor('node_modules/alpha', entry('alpha', '1.0.1', { [field]: ['beta'] }))).length, 1, field);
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
  assert.deepEqual(await findingsFor('node_modules/alpha', entry('alpha', '1.0.1', { license: 'MIT', engines: { node: '>=1' }, os: ['linux'], cpu: ['x64'], libc: ['musl'], dev: true, optional: true, devOptional: true, peer: true, bin: { a: 'a.js' }, funding: {}, deprecated: 'x', peerDependenciesMeta: {} })), []);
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

/** Packages of a made-up lock file, by the folder they lie in. */
type Folders = Record<string, Record<string, unknown>>;

/** A step back, as the list of wanted ones names it. */
interface Step {
  readonly user: string;
  readonly name: string;
  readonly from: string;
  readonly to: string;
}

/**
 * What: The findings for a change from one set of packages to another.
 * Why: The tests below look only at which version each user of a package
 *   gets, so age, checksum and scripts are always fine here.
 * Security/quality: Without a list, the one of the check itself applies,
 *   as it does in continuous integration.
 */
function stepFindings(before: Folders, after: Folders, lowered?: readonly Step[]): Promise<string[]> {
  return lockFindings({ lock: lockWith(after), base: lockWith(before), lookup: () => Promise.resolve(OLD), now: NOW, ...(lowered === undefined ? {} : { lowered }) });
}

/** The finding for a user that gets an older version than before. */
function gets(user: string, name: string, to: string, from: string): string {
  return `${user}: gets ${name} ${to} instead of ${from}; if this is wanted, add it to LOWERED in scripts/lock-check.ts`;
}

/** Fields of an entry that asks for the package "hash". */
const ASKS = { dependencies: { hash: '*' } };

/** The package "cipher", which asks for "hash", and "hash" in this version. */
function cipherWith(version: string, own = '1.0.0'): Folders {
  return { 'node_modules/cipher': entry('cipher', own, ASKS), 'node_modules/hash': entry('hash', version) };
}

test('a package that falls back to an older copy already in the lock file is a finding', async () => {
  const needs = { dependencies: { '@made/curves': '^2.0.1', '@made/hashes': '^2.0.1' } };
  const older = { dependencies: { '@made/hashes': '2.0.1' } };
  const before = {
    'node_modules/@made/curves': entry('@made/curves', '2.5.0', { dependencies: { '@made/hashes': '2.5.0' } }),
    'node_modules/@made/hashes': entry('@made/hashes', '2.5.0'),
    'node_modules/cipher': entry('cipher', '1.0.0', needs),
    'node_modules/signer': entry('signer', '1.0.0', needs),
    'node_modules/signer/node_modules/@made/curves': entry('@made/curves', '2.0.1', older),
    'node_modules/signer/node_modules/@made/hashes': entry('@made/hashes', '2.0.1'),
  };
  const after = {
    'node_modules/@made/curves': entry('@made/curves', '2.0.1', older),
    'node_modules/@made/hashes': entry('@made/hashes', '2.0.1'),
    'node_modules/cipher': entry('cipher', '1.0.0', needs),
    'node_modules/signer': entry('signer', '1.0.0', needs),
  };
  // Nothing here is new, so no other rule can notice it.
  const lookup = (): Promise<Published> => Promise.reject(new Error('asked'));
  const found = await lockFindings({ lock: lockWith(after), base: lockWith(before), lookup, now: NOW });
  assert.deepEqual(found.sort(), [gets('cipher@1.0.0', '@made/curves', '2.0.1', '2.5.0'), gets('cipher@1.0.0', '@made/hashes', '2.0.1', '2.5.0')]);
});

test('only the user that falls back is named, not one that keeps its version', async () => {
  const before = { ...cipherWith('2.5.0'), 'node_modules/signer': entry('signer', '1.0.0', ASKS) };
  const after = { ...before, 'node_modules/cipher/node_modules/hash': entry('hash', '2.0.1') };
  assert.deepEqual(await stepFindings(before, after), [gets('cipher@1.0.0', 'hash', '2.0.1', '2.5.0')]);
});

test('each package a user asks for is compared with itself only', async () => {
  const state = (curves: string): Folders => ({ ...cipherWith('2.5.0'), 'node_modules/cipher': entry('cipher', '1.0.0', { dependencies: { hash: '*', curves: '*' } }), 'node_modules/curves': entry('curves', curves) });
  assert.deepEqual(await stepFindings(state('1.0.0'), state('1.0.0')), []);
  assert.deepEqual(await stepFindings(state('1.0.0'), state('0.9.0')), [gets('cipher@1.0.0', 'curves', '0.9.0', '1.0.0')]);
});

test('every kind of dependency counts, also when it changes its kind', async () => {
  const fields = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
  const state = (field: string, version: string, own = '1.0.0'): Folders => ({ 'node_modules/cipher': entry('cipher', own, { [field]: { hash: '*' } }), 'node_modules/hash': entry('hash', version) });
  for (const [i, field] of fields.entries()) {
    const other = fields[(i + 1) % fields.length] ?? '';
    assert.deepEqual(await stepFindings(state(field, '2.5.0'), state(field, '2.0.1')), [gets('cipher@1.0.0', 'hash', '2.0.1', '2.5.0')], field);
    assert.deepEqual(await stepFindings(state(field, '2.5.0'), state(other, '2.0.1', '1.0.1')), [gets('cipher@1.0.1', 'hash', '2.0.1', '2.5.0')], `${field} to ${other}`);
  }
});

test('the top folder and the workspaces are users as well', async () => {
  for (const [path, user, own] of [['', 'top folder', { name: 'made-up', version: '1.0.0' }], ['packages/one', 'packages/one', { version: '1.0.0' }]] as const) {
    const state = (version: string): Folders => ({ [path]: { ...own, ...ASKS }, 'node_modules/hash': entry('hash', version) });
    assert.deepEqual(await stepFindings(state('2.5.0'), state('2.0.1')), [gets(user, 'hash', '2.0.1', '2.5.0')]);
    assert.deepEqual(await stepFindings(state('2.0.1'), state('2.5.0')), []);
  }
});

test('the copy nearest to the user counts, through all folders above it', async () => {
  const deep = 'node_modules/outer/node_modules/middle/node_modules/cipher';
  const user = { [deep]: entry('cipher', '1.0.0', ASKS) };
  // From the nearest folder to the top one, each hiding those after it.
  const places = [`${deep}/node_modules/hash`, 'node_modules/outer/node_modules/middle/node_modules/hash', 'node_modules/outer/node_modules/hash', 'node_modules/hash'];
  for (const [i, place] of places.entries()) {
    const above = Object.fromEntries(places.slice(i + 1).map((p) => [p, entry('hash', '9.0.0')]));
    const state = (version: string): Folders => ({ ...user, ...above, [place]: entry('hash', version) });
    assert.deepEqual(await stepFindings(state('2.5.0'), state('2.0.1')), [gets('cipher@1.0.0', 'hash', '2.0.1', '2.5.0')], place);
  }
  // Node never looks for a node_modules directly inside another one.
  const posing = { ...cipherWith('2.0.1'), 'node_modules/node_modules/hash': entry('hash', '2.5.0') };
  assert.deepEqual(await stepFindings(cipherWith('2.5.0'), posing), ['node_modules/node_modules/hash: not a place npm installs to', gets('cipher@1.0.0', 'hash', '2.0.1', '2.5.0')]);
  // Copies the user cannot reach say nothing about it.
  const beside = (version: string): Folders => ({ ...user, 'node_modules/hash': entry('hash', '2.0.0'), 'node_modules/other/node_modules/hash': entry('hash', version), [`${deep}/node_modules/other/node_modules/hash`]: entry('hash', version) });
  assert.deepEqual(await stepFindings(beside('2.5.0'), beside('1.0.0')), []);
});

test('packages in the folder of a workspace are found there first, then at the top', async () => {
  const inside = 'packages/one/node_modules';
  const users = { 'packages/one': { version: '1.0.0', ...ASKS }, [`${inside}/cipher`]: entry('cipher', '1.0.0', ASKS) };
  const both = [gets('cipher@1.0.0', 'hash', '2.0.1', '2.5.0'), gets('packages/one', 'hash', '2.0.1', '2.5.0')];
  const near = (version: string): Folders => ({ ...users, 'node_modules/hash': entry('hash', '9.0.0'), [`${inside}/hash`]: entry('hash', version) });
  assert.deepEqual((await stepFindings(near('2.5.0'), near('2.0.1'))).sort(), both);
  const top = (version: string): Folders => ({ ...users, 'node_modules/hash': entry('hash', version) });
  assert.deepEqual((await stepFindings(top('2.5.0'), top('2.0.1'))).sort(), both);
  const own = (version: string): Folders => ({ ...near('2.5.0'), [`${inside}/cipher/node_modules/hash`]: entry('hash', version) });
  assert.deepEqual(await stepFindings(own('2.5.0'), own('2.0.1')), [gets('cipher@1.0.0', 'hash', '2.0.1', '2.5.0')]);
});

test('moving copies without changing what anyone gets is no finding', async () => {
  const users = { 'node_modules/cipher': entry('cipher', '1.0.0', ASKS), 'node_modules/signer': entry('signer', '1.0.0', ASKS) };
  const one = { ...users, 'node_modules/hash': entry('hash', '2.5.0'), 'node_modules/signer/node_modules/hash': entry('hash', '2.0.1') };
  const other = { ...users, 'node_modules/hash': entry('hash', '2.0.1'), 'node_modules/cipher/node_modules/hash': entry('hash', '2.5.0') };
  assert.deepEqual(await stepFindings(one, other), []);
  assert.deepEqual(await stepFindings(other, one), []);
});

test('a workspace used by another one is no finding, although its link has no version', async () => {
  const user = { 'packages/two': { version: '1.0.0', dependencies: { one: '1.0.0', hash: '*' } }, 'node_modules/two': { resolved: 'packages/two', link: true } };
  const state = (version: string): Folders => ({ ...user, 'node_modules/hash': entry('hash', version) });
  assert.deepEqual(await stepFindings(state('2.0.1'), state('2.0.1')), []);
  assert.deepEqual(await stepFindings(state('2.5.0'), state('2.0.1')), [gets('packages/two', 'hash', '2.0.1', '2.5.0')]);
});

test('a new user may bring an old version if the others keep theirs', async () => {
  const added = { 'node_modules/signer': entry('signer', '1.0.0', ASKS), 'node_modules/signer/node_modules/hash': entry('hash', '1.0.0') };
  assert.deepEqual(await stepFindings(cipherWith('2.5.0'), { ...cipherWith('2.5.0'), ...added }), []);
});

test('nothing is compared where a user or a package is missing on one side', async () => {
  const full = cipherWith('2.5.0');
  const without = (path: string, from: Folders): Folders => Object.fromEntries(Object.entries(from).filter(([p]) => p !== path));
  for (const path of Object.keys(full)) {
    assert.deepEqual(await stepFindings(full, without(path, cipherWith('2.0.1'))), [], `${path} removed`);
    assert.deepEqual(await stepFindings(without(path, full), cipherWith('2.0.1')), [], `${path} added`);
  }
  // A new version of the user no longer asks for the package, or starts to.
  const silent = { ...cipherWith('2.0.1'), 'node_modules/cipher': entry('cipher', '1.0.1') };
  assert.deepEqual(await stepFindings(full, silent), []);
  assert.deepEqual(await stepFindings({ ...silent, 'node_modules/hash': entry('hash', '2.5.0') }, cipherWith('2.0.1', '1.0.2')), []);
  // An optional package that is not installed.
  const optional = { 'node_modules/cipher': entry('cipher', '1.0.0', { optionalDependencies: { hash: '*' } }) };
  const installed = { ...optional, 'node_modules/hash': entry('hash', '2.0.1') };
  assert.deepEqual(await stepFindings(optional, installed), []);
  assert.deepEqual(await stepFindings(installed, optional), []);
});

test('of several copies of the same version of a user, the one with the lowest version counts', async () => {
  // Three copies of "cipher", each with a "hash" of its own.
  const copies = (...versions: string[]): Folders => Object.fromEntries(versions.flatMap((version, i) => {
    const path = `${['', 'node_modules/first/', 'node_modules/second/'][i]}node_modules/cipher`;
    return [[path, entry('cipher', '1.0.0', ASKS)], [`${path}/node_modules/hash`, entry('hash', version)]];
  }));
  for (const after of [['1.9.0', '1.10.0', '2.5.0'], ['2.5.0', '1.10.0', '1.9.0'], ['1.10.0', '1.9.0', '2.5.0'], ['1.9.0', '1.9.0']]) {
    assert.deepEqual(await stepFindings(copies('2.5.0', '2.5.0', '2.5.0'), copies(...after)), [gets('cipher@1.0.0', 'hash', '1.9.0', '2.5.0')], after.join());
  }
  // The same before the change: a higher copy that goes away says nothing.
  assert.deepEqual(await stepFindings(copies('2.5.0', '1.9.0', '1.10.0'), copies('1.9.0')), []);
  assert.deepEqual(await stepFindings(copies('2.5.0', '1.9.0', '1.10.0'), copies('1.8.0')), [gets('cipher@1.0.0', 'hash', '1.8.0', '1.9.0')]);
});

test('one version of a user does not hide what another one gets', async () => {
  const curves = (version: string, hashes: string): Record<string, unknown> => entry('@made/curves', version, { dependencies: { '@made/hashes': hashes } });
  const before = {
    'node_modules/@made/curves': curves('2.5.0', '^2.0.1'),
    'node_modules/@made/hashes': entry('@made/hashes', '2.5.0'),
    'node_modules/signer/node_modules/@made/curves': curves('2.0.1', '2.0.1'),
    'node_modules/signer/node_modules/@made/hashes': entry('@made/hashes', '2.0.1'),
  };
  const after = { ...before, 'node_modules/@made/curves/node_modules/@made/hashes': entry('@made/hashes', '2.0.1') };
  assert.deepEqual(await stepFindings(before, after), [gets('@made/curves@2.5.0', '@made/hashes', '2.0.1', '2.5.0')]);
});

test('a new version of a user is compared with the highest one before that is not higher', async () => {
  // Each version of "cipher" with a "hash" of its own.
  const copies = (list: Record<string, string>): Folders => Object.fromEntries(Object.entries(list).flatMap(([own, version], i) => {
    const path = `node_modules/p${i}/node_modules/cipher`;
    return [[path, entry('cipher', own, ASKS)], [`${path}/node_modules/hash`, entry('hash', version)]];
  }));
  const before = { '1.10.0': '2.0.0', '1.9.0': '1.0.0', '3.0.0': '3.0.0' };
  assert.deepEqual(await stepFindings(copies(before), copies({ ...before, '1.10.1': '2.0.0', '3.1.0': '3.1.0' })), []);
  assert.deepEqual(await stepFindings(copies(before), copies({ '1.10.1': '1.5.0' })), [gets('cipher@1.10.1', 'hash', '1.5.0', '2.0.0')]);
  assert.deepEqual(await stepFindings(copies(before), copies({ ...before, '3.1.0': '2.9.0' })), [gets('cipher@3.1.0', 'hash', '2.9.0', '3.0.0')]);
  // Older than all before: nothing to compare with.
  assert.deepEqual(await stepFindings(copies(before), copies({ '1.8.0': '0.1.0' })), []);
});

test('a usual update and an older major version for a new package are no finding', async () => {
  assert.deepEqual(await stepFindings(cipherWith('2.0.1'), cipherWith('2.5.0', '1.1.0')), []);
  const added = { 'node_modules/box': entry('box', '1.0.0', { dependencies: { cipher: '^0.4.0' } }), 'node_modules/box/node_modules/cipher': entry('cipher', '0.4.0', ASKS), 'node_modules/box/node_modules/hash': entry('hash', '1.0.0') };
  assert.deepEqual(await stepFindings(cipherWith('2.5.0'), { ...cipherWith('2.5.0'), ...added }), []);
});

/** Another value for each field that a package may not change on its own. */
const FIXED: Record<string, readonly [unknown, unknown]> = {
  ...Object.fromEntries(['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'].map((field) => [field, [{ beta: '1.0.0', gamma: '1.0.0' }, { beta: '1.0.0', gamma: '1.0.1' }]])),
  peerDependenciesMeta: [{ beta: { optional: true } }, { beta: { optional: false } }],
  os: [['linux'], ['darwin']],
  cpu: [['x64'], ['arm64']],
  libc: [['glibc'], ['musl']],
  engines: [{ node: '>=1' }, { node: '>=2' }],
};

test('a package with the same version and checksum must say the same as before', async () => {
  const [here, there] = ['node_modules/alpha', 'node_modules/box/node_modules/alpha'];
  for (const [field, [one, other]] of Object.entries(FIXED)) {
    for (const [from, to] of [[one, other], [one, undefined], [undefined, one]]) {
      const before = { [here]: entry('alpha', '1.0.0', { [field]: from, hasInstallScript: true }) };
      // Neither another folder nor a change of the script mark hides it.
      for (const [path, script] of [[here, true], [there, true], [here, undefined]] as const) {
        const after = { [path]: entry('alpha', '1.0.0', { [field]: to, hasInstallScript: script }) };
        assert.deepEqual(await stepFindings(before, after), [`${path}: alpha 1.0.0 has another "${field}" than before`], `${field} ${JSON.stringify(to)}`);
      }
      assert.deepEqual(await stepFindings(before, { [here]: entry('alpha', '1.0.1', { [field]: to }) }), [], `${field}, new version`);
    }
  }
});

test('the place, the marks npm sets by place and the order of keys may change', async () => {
  const fields = Object.fromEntries(Object.entries(FIXED).map(([field, [one]]) => [field, one]));
  const turned = Object.fromEntries(Object.entries(fields).map(([field, value]) => [field, Array.isArray(value) ? value : Object.fromEntries(Object.entries(value as object).reverse())]));
  assert.notEqual(JSON.stringify(turned), JSON.stringify(fields));
  const before = { 'node_modules/alpha': entry('alpha', '1.0.0', { ...fields, dev: true }) };
  for (const marks of [{}, { dev: true }, { optional: true }, { devOptional: true }, { peer: true }]) {
    assert.deepEqual(await stepFindings(before, { 'node_modules/box/node_modules/alpha': entry('alpha', '1.0.0', { ...turned, ...marks }) }), []);
  }
});

test('a step back cannot be hidden by what the lock file says about a package', async () => {
  // The user no longer admits that it asks for the package.
  const silent = { ...cipherWith('2.0.1'), 'node_modules/cipher': entry('cipher', '1.0.0') };
  assert.deepEqual(await stepFindings(cipherWith('2.5.0'), silent), ['node_modules/cipher: cipher 1.0.0 has another "dependencies" than before']);
  // A nearer copy of the newer version that npm would not install.
  const decoy = 'node_modules/cipher/node_modules/hash';
  const hidden = { ...cipherWith('2.0.1'), [decoy]: entry('hash', '2.5.0', { optional: true, os: ['none'] }) };
  assert.deepEqual(await stepFindings(cipherWith('2.5.0'), hidden), [`${decoy}: hash 2.5.0 has another "os" than before`]);
});

test('a step back cannot be hidden by a second spelling of a place or a copy beside the usual ones', async () => {
  // Both versions were there before, so no other rule can notice it.
  const lookup = (): Promise<Published> => Promise.reject(new Error('asked'));
  const users = { 'packages/one': { version: '1.0.0', ...ASKS }, 'node_modules/@made/cipher': entry('@made/cipher', '1.0.0', ASKS) };
  const before = { ...users, 'node_modules/hash': entry('hash', '2.5.0'), 'node_modules/signer/node_modules/hash': entry('hash', '2.0.1') };
  const run = (after: Folders): Promise<string[]> => lockFindings({ lock: lockWith(after), base: lockWith(before), lookup, now: NOW });
  // For npm the same folder as node_modules/hash; the later entry counts.
  for (const place of ['./node_modules/hash', 'x/../node_modules/hash']) {
    assert.deepEqual(await run({ ...before, [place]: entry('hash', '2.0.1') }), [`${place}: not a place npm installs to`]);
  }
  // A newer copy for show, nearer to the user than the one it gets.
  for (const place of ['packages/node_modules/hash', 'node_modules/@made/node_modules/hash']) {
    const found = await run({ ...before, 'node_modules/hash': entry('hash', '2.0.1'), [place]: entry('hash', '2.5.0') });
    assert.ok(found.includes(`${place}: not a place npm installs to`), found.join('\n'));
  }
});

test('versions are compared as numbers, with early versions before the final one', async () => {
  const pairs = [
    ['1.9.0', '1.10.0'], ['1.0.9', '1.0.10'], ['9.0.0', '10.0.0'], ['1.9.9', '2.0.0'],
    ['2.0.0-rc.1', '2.0.0'], ['2.0.0-rc.9', '2.0.0-rc.10'], ['1.9.9', '2.0.0-rc.1'], ['2.0.0', '2.0.1-rc.1'],
    ['2.0.0-alpha.9', '2.0.0-beta.1'], ['2.0.0-rc', '2.0.0-rc.1'], ['2.0.0-9', '2.0.0-10'], ['2.0.0-rc.1', '2.0.0-rc.x'], ['2.0.0-a-b.1', '2.0.0-a-b.2'],
  ] as const;
  for (const [lower, higher] of pairs) {
    assert.deepEqual(await stepFindings(cipherWith(higher), cipherWith(lower)), [gets('cipher@1.0.0', 'hash', lower, higher)], `${higher} to ${lower}`);
    assert.deepEqual(await stepFindings(cipherWith(lower), cipherWith(higher)), [], `${lower} to ${higher}`);
  }
});

test('a version that cannot be compared is a finding, before and after', async () => {
  for (const odd of ['next', '2.0', '2.0.0.1', '2.0.0-rc..1']) {
    assert.deepEqual(await stepFindings(cipherWith('2.0.0'), cipherWith(odd)), [`cipher@1.0.0: cannot compare hash ${odd} with 2.0.0`]);
    assert.deepEqual(await stepFindings(cipherWith(odd), cipherWith('2.0.0')), [`cipher@1.0.0: cannot compare hash 2.0.0 with ${odd}`]);
  }
  // Nor may another copy of the user, with a good version, hide it.
  const second = { 'node_modules/first/node_modules/cipher': entry('cipher', '1.0.0', ASKS) };
  for (const [top, inner] of [['next', '2.0.0'], ['2.0.0', 'next']] as const) {
    const after = { ...cipherWith(top), ...second, 'node_modules/first/node_modules/hash': entry('hash', inner) };
    assert.match((await stepFindings(cipherWith('2.0.0'), after)).join('\n'), /^cipher@1\.0\.0: cannot compare hash /mu, `${top}, ${inner}`);
  }
});

test('a wanted step back passes only if all four parts of its entry fit', async () => {
  const step: Step = { user: 'cipher@1.0.0', name: 'hash', from: '2.5.0', to: '2.0.1' };
  const finding = [gets('cipher@1.0.0', 'hash', '2.0.1', '2.5.0')];
  const run = (...lowered: Step[]): Promise<string[]> => stepFindings(cipherWith('2.5.0'), cipherWith('2.0.1'), lowered);
  assert.deepEqual(await run(step), []);
  assert.deepEqual(await run(), finding);
  const wrong: Step[] = [{ ...step, user: 'cipher' }, { ...step, user: 'cipher@1.0.1' }, { ...step, user: 'signer@1.0.0' }, { ...step, name: 'curves' }, { ...step, from: '2.4.0' }, { ...step, to: '2.0.0' }, { ...step, from: '2.0.1', to: '2.5.0' }];
  for (const other of wrong) assert.deepEqual(await run(other), finding, JSON.stringify(other));
  // Parts of different entries do not add up to one.
  assert.deepEqual(await run(...wrong), finding);
  assert.deepEqual(await run(...wrong, step), []);
  // The version of the user is the one after the change.
  for (const [user, count] of [['cipher@1.1.0', 0], ['cipher@1.0.0', 1]] as const) {
    assert.equal((await stepFindings(cipherWith('2.5.0'), cipherWith('2.0.1', '1.1.0'), [{ ...step, user }])).length, count, user);
  }
  // Another user that takes the same step stays a finding.
  const two = (version: string): Folders => ({ ...cipherWith(version), 'node_modules/signer': entry('signer', '1.0.0', ASKS) });
  assert.deepEqual(await stepFindings(two('2.5.0'), two('2.0.1'), [step]), [gets('signer@1.0.0', 'hash', '2.0.1', '2.5.0')]);
});

test('every wanted step back names a user, a package and two versions', () => {
  for (const step of LOWERED) {
    assert.deepEqual(Object.keys(step).sort(), ['from', 'name', 'to', 'user']);
    assert.match(step.user, /^(?:top folder|packages\/[a-z-]+|(?:@[\w.~-]+\/)?[\w.~-]+@\d+\.\d+\.\d+\S*)$/u);
    assert.match(step.name, /^(?:@[\w.~-]+\/)?[\w.~-]+$/u);
    for (const version of [step.from, step.to]) assert.match(version, /^\d+\.\d+\.\d+\S*$/u);
  }
});

test('without a state before, no step back is looked for', async () => {
  assert.deepEqual(await lockFindings({ lock: lockWith(cipherWith('2.0.1')), base: undefined, lookup: () => Promise.resolve(OLD), now: NOW }), []);
  assert.deepEqual(await lockFindings({ lock: lockWith(cipherWith('next')), base: undefined, lookup: () => Promise.resolve(OLD), now: NOW }), []);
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
