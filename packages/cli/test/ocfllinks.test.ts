/**
 * What: Tests that the check of the storage reports a link, or a folder, in
 *   the place of each file that describes the storage or one of its objects:
 *   inventories, their checksum files, the marks of storage and objects, and
 *   the layout.
 * Why: A link to the same bytes reads like the file itself. The case then
 *   passes as whole, but a copy of it can lack the file, and whoever owns the
 *   target can change it later without touching the case.
 * Security/quality: The bytes behind each link are the right ones, so only
 *   the kind of the entry can be the finding. Each test works on a copy.
 *   Links are left out on Windows, where they need a special right; folders
 *   are not.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { lstatSync, mkdirSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { OCFL_LAYOUT_EXTENSION, OCFL_OBJECT_DECLARATION, OCFL_ROOT_DECLARATION, ocflObjectPath } from '@print-to-pdf/core';
import { checkEvent, PASSED, said } from './support/checksaid.ts';
import { saveCapture } from './support/keyshares.ts';
import { newPath, NO_LINKS, ocfl, ocflCase, removeAll, TestCase } from './support/signing.ts';

const { addCustodyEvent } = await import('../src/custody.ts');

const OBJECTS = ['log', 'capture'] as const;
type ObjectName = (typeof OBJECTS)[number];

let whole: TestCase;
/** Identifier of each object, and its folder below the storage. */
const ids = new Map<ObjectName, { readonly id: string; readonly path: string }>();

before(async () => {
  whole = await TestCase.make('ocfl', { signed: true });
  const capture = await saveCapture(newPath('captures'));
  await ocflCase.importCapture(whole.dir, capture, { copied: true });
  // A second version of the capture, so its first one is an earlier one.
  await addCustodyEvent(join(whole.dir, basename(capture)), { action: 'note', note: 'looked at' }, new Date(), undefined, ocflCase.ocflRecordChainHead);
  const { store, members } = await ocflCase.readOcflCase(whole.dir);
  for (const [name, uuid] of [['log', store.info.logObject], ['capture', members[0]?.captureId as string]] as const) {
    const id = `urn:uuid:${uuid}`;
    ids.set(name, { id, path: await ocflObjectPath(id) });
  }
});
after(removeAll);

/** One entry of the storage: how the tests call it, its path there, and the object it belongs to. */
interface Entry {
  readonly what: string;
  readonly path: () => string;
  readonly object?: ObjectName;
}

const FILES: readonly Entry[] = [
  ...OBJECTS.flatMap((object) =>
    ['inventory.json', 'inventory.json.sha256', OCFL_OBJECT_DECLARATION.name, 'v1/inventory.json', 'v1/inventory.json.sha256'].map((file) => ({ what: `${file} of the ${object}`, path: () => `${ids.get(object)?.path as string}/${file}`, object })),
  ),
  ...[OCFL_ROOT_DECLARATION.name, 'ocfl_layout.json', `extensions/${OCFL_LAYOUT_EXTENSION}/config.json`].map((file) => ({ what: `${file} of the storage`, path: () => file })),
];
const EXTENSIONS: Entry = { what: 'the folder "extensions"', path: () => 'extensions' };

/** The storage folder of a case (test helper). */
const storage = (c: TestCase): string => join(c.dir, ocfl.OCFL_FOLDER);

/**
 * What: The findings that name an entry: by its file name, and for an object
 *   also by the object and, in a version folder, by the version.
 * Why: Several files have the same name; the user must find the right one.
 * Security/quality: "inventory.json" does not count where the name goes on
 *   with ".sha256".
 */
function naming(problems: readonly string[], entry: Entry): string[] {
  const parts = entry.path().split('/');
  const file = new RegExp(`(?:^|[^\\w.])${(parts.at(-1) as string).replace(/[.+]/gu, '\\$&')}(?![\\w]|\\.\\w)`, 'u');
  const object = entry.object === undefined ? undefined : ids.get(entry.object);
  return problems.filter((p) => {
    const text = p.replaceAll('\\', '/');
    return file.test(text) && (object === undefined || text.includes(object.path) || text.includes(object.id)) && (parts.at(-2) !== 'v1' || text.includes('v1'));
  });
}

/** Shows that the command fails and does not call the case whole (test helper). */
async function fails(c: TestCase): Promise<void> {
  const r = await said(['case', 'check', c.dir]);
  assert.equal(r.code, 1, r.text);
  assert.doesNotMatch(r.text, PASSED);
  const { code, event } = await checkEvent(c.dir);
  assert.deepEqual([code, event['ok']], [1, false]);
}

describe('the check of a storage with nothing wrong in it', () => {
  it('finds nothing, also in a copy, and every entry these tests replace is there', async () => {
    for (const c of [whole, await whole.copy()]) {
      const found = await ocfl.checkStorageRoot(storage(c));
      assert.deepEqual([found.ok, found.problems], [true, []]);
      const r = await said(['case', 'check', c.dir]);
      assert.equal(r.code, 0, r.text);
      for (const f of FILES) assert.ok(lstatSync(join(storage(c), f.path())).isFile(), f.what);
      assert.ok(lstatSync(join(storage(c), EXTENSIONS.path())).isDirectory());
    }
  });
});

describe('a link in the place of a file of the storage', { skip: NO_LINKS }, () => {
  for (const entry of [...FILES, EXTENSIONS]) {
    it(`is reported by name, although it leads to the same bytes: ${entry.what}`, async () => {
      const c = await whole.copy();
      const path = join(storage(c), entry.path());
      const elsewhere = newPath('elsewhere');
      renameSync(path, elsewhere);
      symlinkSync(elsewhere, path);
      const { ok, problems } = await ocfl.checkStorageRoot(storage(c));
      assert.equal(ok, false, 'the storage is not in order');
      assert.notDeepEqual(naming(problems, entry), [], `named in: ${problems.join('\n')}`);
      await fails(c);
    });
  }
});

describe('a folder in the place of a file of the storage', () => {
  for (const entry of FILES) {
    it(`is an error: ${entry.what}`, async () => {
      const c = await whole.copy();
      const path = join(storage(c), entry.path());
      rmSync(path);
      mkdirSync(path);
      assert.equal((await ocfl.checkStorageRoot(storage(c))).ok, false);
      await fails(c);
    });
  }
});

describe('the text of the specification, which may lie in the storage', () => {
  const SPECIFICATION: Entry = { what: 'ocfl_1.1.md of the storage', path: () => 'ocfl_1.1.md' };

  it('is no finding as a file, but a folder of that name with a file in it is', async () => {
    // The tool does not write it, but the specification allows it.
    const c = await whole.copy();
    const path = join(storage(c), SPECIFICATION.path());
    writeFileSync(path, 'The specification.\n');
    const allowed = await ocfl.checkStorageRoot(storage(c));
    assert.deepEqual([allowed.ok, allowed.problems], [true, []]);
    const r = await said(['case', 'check', c.dir]);
    assert.equal(r.code, 0, r.text);
    assert.match(r.text, PASSED);
    // In a folder, anything could be hidden behind the allowed name.
    rmSync(path);
    mkdirSync(path);
    writeFileSync(join(path, 'inside.txt'), 'x');
    const { ok, problems } = await ocfl.checkStorageRoot(storage(c));
    assert.equal(ok, false, 'the storage is not in order');
    assert.notDeepEqual(naming(problems, SPECIFICATION), [], `named in: ${problems.join('\n')}`);
    await fails(c);
  });
});
