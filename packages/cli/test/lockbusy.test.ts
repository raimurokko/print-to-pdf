/**
 * What: Tests for the locks of an encrypted case and of a storage object
 *   while the file system refuses a step for a moment or for good.
 * Why: Windows can answer EPERM or EBUSY while a file is being deleted or
 *   scanned. That must not stop a step, and must not turn a finished step
 *   into an error.
 * Security/quality: Also checks that waiting never removes the new lock of
 *   another run, and that the work never starts without the lock.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdtemp, readdir, readFile, rm, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { before, describe, it, mock } from 'node:test';
import { withCaseLock } from '../src/casejournal.ts';
import { CryptError } from '../src/caseformat.ts';
import { type LockFs, namingLeftLocks, NODE_LOCK_FS } from '../src/filelock.ts';
import { cliMessages } from '../src/messages.ts';
import { OcflError, withObjectLock } from '../src/ocfl.ts';
import { cleanUpAndEnd, LOCK_TEST, PATIENT_FS, refusing, vanishing } from './support/busyfs.ts';

let root = '';
before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-busy-'));
});
cleanUpAndEnd(async () => {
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
      it(`waits out a short ${code} when taking and freeing it`, LOCK_TEST, async () => {
        const dir = await folder();
        const busy = refusing(code, { 'create lock': 5, 'remove lock': 5 });
        assert.equal(await run(dir, async () => ((await readdir(dir)).length === 1 ? 'held' : 'not held'), busy.fs), 'held');
        assert.equal(busy.waits(), 10);
        assert.deepEqual(await readdir(dir), []);
      });

      it(`names a lasting ${code} and never starts the work`, LOCK_TEST, async () => {
        const dir = await folder();
        let started = false;
        const busy = refusing(code, { 'create lock': Infinity });
        await assert.rejects(run(dir, async () => {
          started = true;
          return '';
        }, busy.fs), (e: NodeJS.ErrnoException) => e.code === code && !held(e));
        assert.equal(started, false);
        assert.ok(busy.waited() >= 800 && busy.waited() <= 1500, `about a second: ${busy.waited()} ms`);
        assert.deepEqual(await readdir(dir), []);
      });
    }

    it('reports any other error at once', LOCK_TEST, async () => {
      const denied = refusing('EACCES', { 'create lock': Infinity });
      await assert.rejects(run(await folder(), async () => '', denied.fs), { code: 'EACCES' });
      assert.equal(denied.waits(), 0);
    });

    it('keeps the result of finished work, and the error of failed work, when the lock stays', LOCK_TEST, async () => {
      const dir = await folder();
      assert.equal(await run(dir, async () => 'done', refusing('EPERM', { 'remove lock': Infinity }).fs), 'done');
      assert.equal((await readdir(dir)).length, 1);
      const other = await folder();
      await assert.rejects(run(other, async () => {
        throw new Error('the work failed');
      }, refusing('EPERM', { 'remove lock': Infinity }).fs), /the work failed/u);
    });

    it('removes an old lock although it is refused for a moment, and names a lasting refusal', LOCK_TEST, async () => {
      const dir = await folder();
      const path = await lockPath(run, dir);
      await leaveOld(path);
      assert.equal(await run(dir, async () => 'done', refusing('EBUSY', { 'remove lock': 3 }).fs), 'done');
      assert.deepEqual(await readdir(dir), []);
      await leaveOld(path);
      const lasting = refusing('EBUSY', { 'remove lock': Infinity });
      await assert.rejects(run(dir, async () => 'done', lasting.fs), { code: 'EBUSY' });
      assert.ok(lasting.waited() >= 800 && lasting.waited() <= 1500, `about a second: ${lasting.waited()} ms`);
      assert.equal(await readFile(path, 'utf8'), 'left over');
    });

    it('is tried again, and nothing removed, when it vanished before it could be looked at', LOCK_TEST, async () => {
      const seen = vanishing();
      assert.equal(await run(await folder(), async () => {
        assert.deepEqual(seen.steps, ['wait']);
        return 'done';
      }, seen.fs), 'done');
      assert.deepEqual(seen.steps, ['wait', 'remove']);
    });

    it('is cleared by the next step of the same process when it could not be freed', LOCK_TEST, async () => {
      const dir = await folder();
      const stuck = (): LockFs => refusing('EPERM', { 'remove lock': Infinity }).fs;
      assert.equal(await run(dir, async () => 'first', stuck()), 'first');
      // Still not removable: the system's reason, never "another run".
      await assert.rejects(run(dir, async () => 'no', stuck()), { code: 'EPERM' });
      // Refused for a moment only, and two steps at once: one after the
      // other, or refused as held; never both at work.
      let atWork = 0;
      const work = async (): Promise<string> => {
        atWork += 1;
        assert.equal(atWork, 1, 'one at a time');
        await new Promise((r) => setTimeout(r, 30));
        atWork -= 1;
        return 'done';
      };
      const both = await Promise.allSettled([run(dir, work, refusing('EPERM', { 'remove lock': 2 }).fs), run(dir, work)]);
      assert.ok(both.some((r) => r.status === 'fulfilled'));
      for (const r of both) if (r.status === 'rejected') assert.ok(held(r.reason), String(r.reason));
      assert.deepEqual(await readdir(dir), []);
    });

    it('is cleared by one step only when two find it, so none removes the new lock of the other', LOCK_TEST, async () => {
      const dir = await folder();
      await run(dir, async () => 'first', refusing('EPERM', { 'remove lock': Infinity }).fs);
      let atWork = 0;
      let most = 0;
      let working = (): void => undefined;
      const secondWorks = new Promise<void>((r) => {
        working = r;
      });
      const work = async (): Promise<string> => {
        atWork += 1;
        most = Math.max(most, atWork);
        working();
        await new Promise((r) => setTimeout(r, 150));
        atWork -= 1;
        return 'done';
      };
      // The first step is held right before it removes the left lock, until
      // the second one is at work (which must not happen) or time is up.
      let reached = (): void => undefined;
      const atRemoval = new Promise<void>((r) => {
        reached = r;
      });
      let removals = 0;
      const first = run(dir, work, {
        ...PATIENT_FS,
        // Really waits: the second step may be at work for a while.
        wait: NODE_LOCK_FS.wait,
        remove: async (path) => {
          removals += 1;
          if (removals === 1) {
            reached();
            await Promise.race([secondWorks, new Promise((r) => setTimeout(r, 150))]);
          }
          await PATIENT_FS.remove(path);
        },
      });
      await atRemoval;
      const second = run(dir, work, NODE_LOCK_FS);
      const both = await Promise.allSettled([first, second]);
      assert.equal(most, 1, 'never two at work');
      assert.equal(both[0].status, 'fulfilled');
      if (both[1].status === 'rejected') assert.ok(held(both[1].reason), String(both[1].reason));
    });

    it('holds a text of its own each time, even within one moment', LOCK_TEST, async () => {
      mock.timers.enable({ apis: ['Date'], now: Date.now() });
      try {
        const dir = await folder();
        const text = (): Promise<string> => run(dir, async () => readFile(join(dir, (await readdir(dir))[0] as string), 'utf8'), PATIENT_FS);
        assert.notEqual(await text(), await text());
      } finally {
        mock.timers.reset();
      }
    });

    it('is waited for by that next step while it is refused, and no longer a matter once it is gone', LOCK_TEST, async () => {
      const dir = await folder();
      const stuck = (): LockFs => refusing('EPERM', { 'remove lock': Infinity }).fs;
      await run(dir, async () => 'first', stuck());
      const busy = refusing('EPERM', { 'remove lock': 5 });
      assert.equal(await run(dir, async () => 'done', busy.fs), 'done');
      assert.equal(busy.waits(), 5);
      await run(dir, async () => 'first', stuck());
      const lasting = refusing('EPERM', { 'remove lock': Infinity });
      await assert.rejects(run(dir, async () => 'no', lasting.fs), { code: 'EPERM' });
      assert.ok(lasting.waited() >= 800 && lasting.waited() <= 1500, `about a second: ${lasting.waited()} ms`);
      // Someone deleted the file by hand before the end of the command:
      // nothing to name.
      const named: string[] = [];
      await namingLeftLocks((l) => named.push(l), async () => {
        const other = await folder();
        assert.equal(await run(other, async () => 'done', stuck()), 'done');
        const files = await readdir(other);
        assert.equal(files.length, 1);
        await rm(join(other, files[0] as string));
      });
      assert.deepEqual(named, []);
    });

    it('is not removed by that next step once another run has taken it over', LOCK_TEST, async () => {
      const dir = await folder();
      await run(dir, async () => 'first', refusing('EPERM', { 'remove lock': Infinity }).fs);
      const path = join(dir, (await readdir(dir))[0] as string);
      await writeFile(path, 'of another run');
      await assert.rejects(run(dir, async () => 'no', PATIENT_FS), held);
      assert.equal(await readFile(path, 'utf8'), 'of another run');
    });

    it('is named at the end of the command if it is still there, only then, and only by its own command', LOCK_TEST, async () => {
      const dir = await folder();
      const named: string[] = [];
      const others: string[] = [];
      let release = (): void => undefined;
      const gate = new Promise<void>((r) => {
        release = r;
      });
      const other = namingLeftLocks((l) => others.push(l), () => gate);
      const lasting = refusing('EPERM', { 'remove lock': Infinity });
      assert.equal(await namingLeftLocks((l) => named.push(l), () => run(dir, async () => 'done', lasting.fs)), 'done');
      release();
      await other;
      const path = join(dir, (await readdir(dir))[0] as string);
      assert.deepEqual([named, others], [[path], []]);
      // Also when the command fails, with its error unchanged.
      const failed = await folder();
      await assert.rejects(namingLeftLocks((l) => named.push(l), () => run(failed, async () => {
        throw new Error('the work failed');
      }, refusing('EPERM', { 'remove lock': Infinity }).fs)), /the work failed/u);
      assert.equal(named.length, 2);
      // Removable again by the end of the command (the wait is over): gone,
      // and nothing is said.
      const later = await folder();
      await namingLeftLocks((l) => named.push(l), () => run(later, async () => 'done', refusing('EPERM', { 'remove lock': 41 }).fs));
      assert.equal(named.length, 2);
      assert.deepEqual(await readdir(later), []);
    });

    it('never removes the new lock of another run that came first', LOCK_TEST, async () => {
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
  it('is reported as locked if it never can be read or taken', LOCK_TEST, async () => {
    let waits = 0;
    const fs: LockFs = {
      ...PATIENT_FS,
      create: async () => {
        throw Object.assign(new Error('taken'), { code: 'EEXIST' });
      },
      wait: async () => {
        waits += 1;
        await PATIENT_FS.wait(0);
      },
    };
    await assert.rejects(withCaseLock(await folder(), async () => 'done', fs), (e: unknown) => e instanceof CryptError && e.reason === 'locked');
    assert.ok(waits > 0 && waits <= 1000, `bounded: ${waits}`);
  });
});

describe('the pause between two tries', () => {
  it('really waits', LOCK_TEST, async () => {
    const start = performance.now();
    await NODE_LOCK_FS.wait(50);
    assert.ok(performance.now() - start >= 45);
  });
});

describe('words for a lock file that could not be deleted', () => {
  it('name the file and say that the result stands', () => {
    assert.match(cliMessages('de').lockLeft('/x/.lock'), /ließ sich nicht löschen: \/x\/\.lock\. Am Ergebnis dieses Laufs ändert das nichts/u);
    assert.match(cliMessages('en').lockLeft('/x/.lock'), /could not be deleted: \/x\/\.lock\. This does not change the result/u);
  });
});
