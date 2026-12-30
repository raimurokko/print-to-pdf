/**
 * What: Tests "case migrate" and "case add" when a file next to a capture is
 *   there but cannot be read: the private record or the chain of custody.
 *   The command stops, names the file and leaves everything as it was.
 * Why: Such a file belongs to another account or lies on a bad drive. If the
 *   command went on without it, the new case would lack it, the check would
 *   call that case whole, and the user would delete the old one.
 * Security/quality: The right to read is taken from real files and given back
 *   whatever happens. Whole files and captures without a private record are
 *   tried as well, as only a file that is not there may be left out. No
 *   network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { LANGS, PASSED, said } from './support/checksaid.ts';
import { captureWithRecord, entriesOf, sampleCase, type Sample, stateOf } from './support/notreal.ts';
import { newPath, NO_LOCKING, removeAll, type TestCase } from './support/signing.ts';

/** Longest time for one test. */
const LIMIT = { timeout: 300_000 } as const;
const LOCKED = { ...LIMIT, skip: NO_LOCKING } as const;

let older: Sample;
let current: Sample;
before(async () => {
  older = await sampleCase('folder', true);
  current = await sampleCase('ocfl', true);
}, LIMIT);
after(removeAll);

/** What would say that the file is not there, or that nothing is wrong. */
const NOT_THERE = /fehlt|keine Verwahrkette|has no chain|missing/iu;

/** Does some work while nobody may read a file (test helper). */
async function locked(file: string, work: () => Promise<void>): Promise<void> {
  chmodSync(file, 0);
  try {
    await work();
  } finally {
    chmodSync(file, 0o600);
  }
}

/** The paths in a case that end with a name (test helper). */
const holding = (dir: string, name: string): string[] => entriesOf(dir).filter((n) => n.endsWith(name));
/** Shows that a case passes its check (test helper). */
async function passes(dir: string): Promise<void> {
  const r = await said(['case', 'check', dir]);
  assert.equal(r.code, 0, r.text);
  assert.match(r.text, PASSED);
}

describe('"case migrate"', () => {
  /** A new path in a folder of its own, so that anything left next to it is seen (test helper). */
  function target(): string {
    const folder = newPath('new');
    mkdirSync(folder);
    return join(folder, 'case');
  }
  const migrate = (c: TestCase, to: string): string[] => ['case', 'migrate', c.dir, to, '--signing-passphrase', 'env:SP'];

  for (const n of [0, 1] as const) {
    it(`stops at a private record that cannot be read, names it and makes no case: capture ${n + 1}`, LOCKED, async () => {
      const c = await older.c.copy();
      const file = c.path(`${older.folders[n]}_private.json`);
      const was = await stateOf(c.dir);
      await locked(file, async () => {
        const names = entriesOf(c.dir);
        for (const lang of LANGS) {
          const to = target();
          const r = await said(migrate(c, to), { lang, env: c.env });
          assert.equal(r.code, 2, r.text);
          assert.ok(r.text.includes(file), r.text);
          assert.doesNotMatch(r.text, NOT_THERE);
          assert.deepEqual(entriesOf(dirname(to)), [], 'no new case and nothing left of one');
        }
        assert.deepEqual(entriesOf(c.dir), names);
      });
      assert.deepEqual(await stateOf(c.dir), was, 'the old case is as before');
    });
  }

  it('takes along the private records that are there, and needs none', LIMIT, async () => {
    for (const without of [false, true]) {
      const c = await older.c.copy();
      const [first, second] = older.folders.map((f) => `${f}_private.json`) as [string, string];
      if (without) rmSync(c.path(first));
      const record = readFileSync(c.path(second));
      const to = target();
      const r = await said(migrate(c, to), { env: c.env });
      assert.equal(r.code, 0, r.text);
      assert.deepEqual([holding(to, first).length, holding(to, second).length], [without ? 0 : 1, 1]);
      assert.deepEqual(readFileSync(join(to, holding(to, second)[0] as string)), record, 'with the same bytes');
      await passes(to);
    }
  });
});

describe('"case add"', () => {
  /** What cannot be read, and the command that needs it. */
  const NEEDED = [
    ['the private record, if it is asked for', '_private.json', ['--private-record']],
    ['the chain of custody', '_custody.jsonl', []],
    ['the chain of custody, with the private record asked for', '_custody.jsonl', ['--private-record']],
  ] as const;

  for (const [what, ending, options] of NEEDED) {
    it(`stops at a file that cannot be read, names it and writes nothing: ${what}`, LOCKED, async () => {
      const c = await current.c.copy();
      const capture = await captureWithRecord(newPath('captures'), 3);
      const file = `${capture}${ending}`;
      const was = [await stateOf(c.dir), await stateOf(dirname(capture))];
      await locked(file, async () => {
        for (const lang of LANGS) {
          const r = await said(['case', 'add', c.dir, capture, ...options], { lang, env: c.env });
          assert.equal(r.code, 2, r.text);
          assert.ok(r.text.includes(file), r.text);
          assert.doesNotMatch(r.text, NOT_THERE);
        }
        assert.deepEqual(await stateOf(c.dir), was[0], 'the case is as before');
      });
      assert.deepEqual([await stateOf(c.dir), await stateOf(dirname(capture))], was, 'and so is the capture');
      await passes(c.dir);
    });
  }

  for (const [what, options, there, taken] of [
    ['a whole capture', ['--private-record'], true, 1],
    ['a whole capture, without asking for its private record', [], true, 0],
    ['a capture without a private record', ['--private-record'], false, 0],
  ] as const) {
    it(`takes in ${what}`, LIMIT, async () => {
      const c = await current.c.copy();
      const capture = await captureWithRecord(newPath('captures'), 3);
      const record = `${capture}_private.json`;
      if (!there) rmSync(record);
      const r = await said(['case', 'add', c.dir, capture, ...options], { env: c.env });
      assert.equal(r.code, 0, r.text);
      const found = holding(c.dir, basename(record));
      assert.equal(found.length, taken, 'the private record in the case');
      if (taken === 1) assert.deepEqual(readFileSync(join(c.dir, found[0] as string)), readFileSync(record));
      assert.equal(existsSync(record), there, 'the original stays');
      await passes(c.dir);
    });
  }
});
