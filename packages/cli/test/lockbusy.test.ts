/**
 * What: Tests for the locks of an encrypted case and of a storage object
 *   while the file system refuses a step for a moment or for good.
 * Why: Windows can answer EPERM or EBUSY while a file is being deleted or
 *   scanned. That must not stop a step, and must not turn a finished step
 *   into an error.
 * Security/quality: Also checks that waiting never removes the new lock of
 *   another run, and that the work never starts without the lock.
 */
import assert from 'node:assert/strict';
import { mkdtemp, readdir, readFile, rm, stat, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { withCaseLock } from '../src/casejournal.ts';
import { CryptError } from '../src/caseformat.ts';
import { type LockFs, NODE_LOCK_FS } from '../src/filelock.ts';
import { OcflError, withObjectLock } from '../src/ocfl.ts';
import { refusing } from './support/busyfs.ts';

let root = '';
before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-busy-'));
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

type Run = (dir: string, work: () => Promise<string>, fs?: LockFs) => Promise<string>;

/** The two locks, called alike, each with its reason for "held by another run". */
const LOCKS: ReadonlyArray<{ name: string; run: Run; held: (e: unknown) => boolean }> = [
  { name: 'encrypted case', run: (dir, work, fs) => withCaseLock(dir, work, fs), held: (e) => e instanceof CryptError && e.reason === 'locked' },
  { name: 'storage object', run: (dir, work, fs) => withObjectLock(dir, 'urn:x:1', work, fs), held: (e) => e instanceof OcflError && /being changed by another run/u.test(e.message) },
];

/** A fresh folder (test helper). */
const folder = (): Promise<string> => mkdtemp(join(root, 'f-'));

/** The path of the lock while it is held (test helper). */
async function lockPath(run: Run, dir: string): Promise<string> {
  const names = await run(dir, async () => (await readdir(dir)).join('|'));
  assert.ok(names !== '' && !names.includes('|'), 'exactly one lock file');
  return join(dir, names);
}

/** Leaves a lock that is an hour old (test helper). */
async function leaveOld(path: string): Promise<void> {
  await writeFile(path, 'left over');
  const past = new Date(Date.now() - 3_600_000);
  await utimes(path, past, past);
}

for (const { name, run, held } of LOCKS) {
  describe(`the lock of an ${name}`.replace('an storage', 'a storage'), () => {
    for (const code of ['EPERM', 'EBUSY']) {
      it(`waits out a short ${code} when taking and freeing it`, async () => {
        const dir = await folder();
        const busy = refusing(code, { 'create lock': 5, 'remove lock': 5 });
        assert.equal(await run(dir, async () => ((await readdir(dir)).length === 1 ? 'held' : 'not held'), busy.fs), 'held');
        assert.equal(busy.waits(), 10);
        assert.deepEqual(await readdir(dir), []);
      });

      it(`names a lasting ${code} and never starts the work`, async () => {
        const dir = await folder();
        let started = false;
        const busy = refusing(code, { 'create lock': Infinity });
        await assert.rejects(run(dir, async () => {
          started = true;
          return '';
        }, busy.fs), (e: NodeJS.ErrnoException) => e.code === code && !held(e));
        assert.equal(started, false);
        assert.ok(busy.waits() > 0 && busy.waits() <= 100, `bounded: ${busy.waits()}`);
        assert.deepEqual(await readdir(dir), []);
      });
    }

    it('reports any other error at once', async () => {
      const denied = refusing('EACCES', { 'create lock': Infinity });
      await assert.rejects(run(await folder(), async () => '', denied.fs), { code: 'EACCES' });
      assert.equal(denied.waits(), 0);
    });

    it('keeps the result of finished work, and the error of failed work, when the lock stays', async () => {
      const dir = await folder();
      assert.equal(await run(dir, async () => 'done', refusing('EPERM', { 'remove lock': Infinity }).fs), 'done');
      assert.equal((await readdir(dir)).length, 1);
      const other = await folder();
      await assert.rejects(run(other, async () => {
        throw new Error('the work failed');
      }, refusing('EPERM', { 'remove lock': Infinity }).fs), /the work failed/u);
    });

    it('removes an old lock although it is refused for a moment, and names a lasting refusal', async () => {
      const dir = await folder();
      const path = await lockPath(run, dir);
      await leaveOld(path);
      assert.equal(await run(dir, async () => 'done', refusing('EBUSY', { 'remove lock': 3 }).fs), 'done');
      assert.deepEqual(await readdir(dir), []);
      await leaveOld(path);
      const lasting = refusing('EBUSY', { 'remove lock': Infinity });
      await assert.rejects(run(dir, async () => 'done', lasting.fs), { code: 'EBUSY' });
      assert.ok(lasting.waits() <= 100, `bounded: ${lasting.waits()}`);
      assert.equal(await readFile(path, 'utf8'), 'left over');
    });

    it('never removes the new lock of another run that came first', async () => {
      const dir = await folder();
      const path = await lockPath(run, dir);
      await leaveOld(path);
      let swapped = false;
      // While this run waits, another one replaces the old lock by its own.
      const busy = refusing('EPERM', { 'remove lock': 1 }, async () => {
        if (swapped) return;
        swapped = true;
        await writeFile(path, 'of another run');
      });
      await assert.rejects(run(dir, async () => 'done', busy.fs), held);
      assert.equal(await readFile(path, 'utf8'), 'of another run');
    });
  });
}

describe('the lock of an encrypted case that vanishes', () => {
  it('is tried again without removing anything', async () => {
    const dir = await folder();
    const path = join(dir, '.lock');
    let tries = 0;
    let removed = 0;
    // The first try meets a lock that is gone right after.
    const fs: LockFs = {
      ...NODE_LOCK_FS,
      create: async (p, text, mode) => {
        tries += 1;
        if (tries === 1) throw Object.assign(new Error('taken'), { code: 'EEXIST' });
        await NODE_LOCK_FS.create(p, text, mode);
      },
      remove: async (p) => {
        removed += 1;
        await NODE_LOCK_FS.remove(p);
      },
      wait: async () => undefined,
    };
    assert.equal(await withCaseLock(dir, async () => {
      assert.equal(removed, 0);
      if (process.platform !== 'win32') assert.equal((await stat(path)).mode & 0o600, 0o600);
      return 'done';
    }, fs), 'done');
    assert.equal(removed, 1);
  });

  it('is reported as locked if it never can be read or taken', async () => {
    let waits = 0;
    const fs: LockFs = {
      ...NODE_LOCK_FS,
      create: async () => {
        throw Object.assign(new Error('taken'), { code: 'EEXIST' });
      },
      wait: async () => {
        waits += 1;
      },
    };
    await assert.rejects(withCaseLock(await folder(), async () => 'done', fs), (e: unknown) => e instanceof CryptError && e.reason === 'locked');
    assert.ok(waits > 0 && waits <= 1000, `bounded: ${waits}`);
  });
});
