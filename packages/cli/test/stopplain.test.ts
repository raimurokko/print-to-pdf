/**
 * What: Tests what a stop signal (Ctrl+C, terminal closed, kill) does with
 *   registered folders of plain text when removing them does not work at
 *   once: it is tried again until the folder is seen to be gone, for a
 *   limited time, and a folder that stays is always told.
 * Why: The signal can come while the same folder is already being removed in
 *   the background. Two removals of one folder get in each other's way, and
 *   a single try that gives up leaves readable content behind.
 * Security/quality: Each case is a process of its own with a real signal.
 *   Failures of the system are brought about in that process only (see
 *   support/stopplain-child.ts), so no result depends on chance; two tests
 *   leave the system alone and look at what really happens.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { type Ended, type Folder, NO_RIGHTS, NO_SIGNALS, type Plan, type Refusal, stopWith } from './support/stopplain.ts';

/** Longest time for one test; each normally takes well under half a minute. */
const LIMIT = { timeout: 180_000, skip: NO_SIGNALS } as const;
/** The clean-up may repeat for five seconds; the rest is for a busy computer. */
const WHOLE_LIMIT_MS = 5_000 + 2_000;
/** What needs no repeating is done long before this. */
const AT_ONCE_MS = 2_000;
/** More tries than this in five seconds means that there are no pauses. */
const MOST_TRIES = 1_000;
/** Codes that come when two removals of one folder meet, or can come when a file is in use for a moment. */
const PASSING = ['ENOTEMPTY', 'ENOENT', 'EBUSY', 'EPERM'] as const;
/** Codes after which another try is of no use, except the first one on Windows. */
const LASTING = ['EACCES', 'EROFS'] as const;
/** Runs of the test that leaves everything to chance. */
const RACES = 60;

let root = '';
let count = 0;
before(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), 'ptp-stopplain-')));
});
after(() => rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }));

/** Stops a process with these folders, each run in a folder of its own (test helper). */
function stop(folders: readonly Folder[], more: Omit<Plan, 'dir' | 'folders'> = {}, signal: NodeJS.Signals = 'SIGINT', afterMs = 0): Promise<Ended> {
  count += 1;
  const dir = mkdtempSync(join(root, `${count}-`));
  return stopWith({ dir, folders, ...more }, signal, afterMs);
}

/** Shows that the process ended by itself with this code (test helper). */
const endedWith = (r: Ended, code = 130): void => assert.deepEqual([r.code, r.signal], [code, null], JSON.stringify(r));

/** Shows that every folder is gone and nothing was said about one (test helper). */
function allGone(r: Ended, why: string, code = 130): void {
  endedWith(r, code);
  assert.deepEqual([r.left, r.told], [[], []], `${why}: ${JSON.stringify(r)}`);
}

/** Shows that exactly these folders are left and that each was told once, with an error (test helper). */
function leftAndTold(r: Ended, names: readonly string[], why: string): void {
  endedWith(r);
  assert.deepEqual(r.left, names, `${why}, what is left: ${JSON.stringify(r)}`);
  assert.deepEqual(r.told.map((t) => t.folder).sort(), [...names].sort(), `${why}, what is told: ${JSON.stringify(r)}`);
  assert.ok(r.told.every((t) => t.isError), `${why}: told with an error, as its code or text is shown`);
}

describe('a stop signal with folders that can be removed', { concurrency: true }, () => {
  for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143], ['SIGHUP', 129]] as const) {
    it(`${signal}: does all steps first, then removes every folder, and ends with ${code}`, LIMIT, async () => {
      const r = await stop([{ name: 'a' }, { name: 'b', files: 300 }, { name: 'c' }], { steps: ['one', 'throws', 'two'] }, signal);
      allGone(r, 'three folders', code);
      assert.deepEqual(r.order, ['step one', 'step throws', 'step two', 'try a', 'try b', 'try c']);
    });
  }

  it('takes a folder that never was or is already gone as done, at once and without a word', LIMIT, async () => {
    const r = await stop([{ name: 'never', before: 'never made' }, { name: 'gone', before: 'gone' }, { name: 'there' }]);
    allGone(r, 'nothing to remove');
    assert.ok(r.ms < AT_ONCE_MS, `${r.ms} ms`);
  });

  it('leaves a folder alone whose registration was taken back, also after its removal failed and was told', LIMIT, async () => {
    const r = await stop([{ name: 'kept', before: 'forgotten' }, { name: 'failed', removal: 'failed' }, { name: 'there' }]);
    endedWith(r);
    assert.deepEqual([r.left, r.told.map((t) => t.folder)], [['kept', 'failed'], ['failed']]);
    assert.deepEqual(r.tries, { there: 1 });
  });
});

describe('a stop signal with a folder that cannot be removed at once', { concurrency: true }, () => {
  for (const removal of [undefined, 'under way'] as const) {
    const when = removal === undefined ? 'nobody else removes' : 'is being removed already';
    for (const code of PASSING) {
      it(`tries again after ${code} until a folder that ${when} is gone`, LIMIT, async () => {
        const r = await stop([{ name: 'a', refuse: { code, tries: 3 }, ...(removal === undefined ? {} : { removal }) }]);
        allGone(r, code);
        assert.equal(r.tries['a'], 4);
      });
    }

    it(`looks for itself whether a folder that ${when} is gone, and tries again if a removal only said so`, LIMIT, async () => {
      const r = await stop([{ name: 'a', refuse: { tries: 3 }, ...(removal === undefined ? {} : { removal }) }]);
      allGone(r, 'said to be removed');
      assert.equal(r.tries['a'], 4);
    });
  }

  it('tries again after EACCES on Windows, where a file in use can show like that, but not after EROFS', LIMIT, async () => {
    const passes = await stop([{ name: 'a', refuse: { code: 'EACCES', tries: 3 } }], { platform: 'win32' });
    allGone(passes, 'EACCES that passes');
    assert.equal(passes.tries['a'], 4);
    const lasts = await stop([{ name: 'a', refuse: { code: 'EACCES' } }, { name: 'b', refuse: { code: 'EROFS' } }], { platform: 'win32' });
    leftAndTold(lasts, ['a', 'b'], 'failures that last');
    assert.ok((lasts.tries['a'] ?? 0) > 1 && lasts.ms <= WHOLE_LIMIT_MS, `${lasts.tries['a']} tries, ${lasts.ms} ms`);
    assert.equal(lasts.tries['b'], 1);
  });

  it('goes on trying for seconds, with pauses', LIMIT, async () => {
    const r = await stop([{ name: 'a', refuse: { code: 'ENOTEMPTY', forMs: 2_500 } }]);
    allGone(r, 'free after 2.5 seconds');
    assert.ok((r.tries['a'] ?? 0) <= MOST_TRIES, `${r.tries['a']} tries`);
  });

  it('still tries again when the first try alone took longer than the time for repeating', LIMIT, async () => {
    const r = await stop([{ name: 'a', refuse: { code: 'EBUSY', tries: 2, slowMs: 5_500 } }]);
    allGone(r, 'a slow first try');
    assert.equal(r.tries['a'], 3);
    assert.ok(r.ms >= 5_400, `the first try was slow: ${r.ms} ms`);
  });

  it('says nothing about a folder that is gone although its removal failed', LIMIT, async () => {
    for (const code of PASSING) {
      const r = await stop([{ name: 'a', refuse: { code, vanishes: true } }]);
      allGone(r, code);
      assert.ok(r.ms < AT_ONCE_MS, `${r.ms} ms`);
    }
  });

  for (const [signal, code, further] of [['SIGINT', 130, ['SIGTERM', 'SIGHUP', 'SIGINT']], ['SIGTERM', 143, ['SIGINT', 'SIGINT', 'SIGHUP']], ['SIGHUP', 129, ['SIGINT', 'SIGTERM']]] as const) {
    it(`is not disturbed by further signals while it tries again after ${signal}`, LIMIT, async () => {
      const r = await stop([{ name: 'a', refuse: { code: 'EBUSY', forMs: 500 } }, { name: 'b' }], { further, steps: ['one'] }, signal);
      allGone(r, 'further signals', code);
      assert.deepEqual(r.order, ['step one', 'try a', 'try b'], 'nothing is done twice');
    });
  }

  it('removes a folder into which something really is still written', LIMIT, async () => {
    const r = await stop([{ name: 'a', files: 500, busyMs: 800 }]);
    allGone(r, 'a busy folder');
  });
});

describe('a stop signal with a folder that stays', { concurrency: true }, () => {
  /** Failures that never end, by their name. */
  const FOR_GOOD: Readonly<Record<string, Refusal>> = { ENOTEMPTY: { code: 'ENOTEMPTY' }, ENOENT: { code: 'ENOENT' }, EBUSY: { code: 'EBUSY' }, 'a removal that only says it worked': {} };
  for (const [name, refuse] of Object.entries(FOR_GOOD)) {
    it(`tells it once after repeated tries, within the time limit: ${name}`, LIMIT, async () => {
      const r = await stop([{ name: 'a', refuse }]);
      leftAndTold(r, ['a'], name);
      const tries = r.tries['a'] ?? 0;
      assert.ok(tries > 1 && tries <= MOST_TRIES, `${tries} tries`);
      assert.ok(r.ms <= WHOLE_LIMIT_MS, `${r.ms} ms`);
    });
  }

  for (const code of LASTING) {
    it(`tells it at once after ${code}, without another try, and goes on to the next folder`, LIMIT, async () => {
      const r = await stop([{ name: 'a', refuse: { code } }, { name: 'b' }]);
      leftAndTold(r, ['a'], code);
      assert.equal(r.told[0]?.code, code);
      assert.deepEqual(r.tries, { a: 1, b: 1 });
      assert.ok(r.ms < AT_ONCE_MS, `${r.ms} ms`);
    });
  }

  it('tells it when rights really keep it from being removed or seen', { ...LIMIT, skip: NO_RIGHTS }, async () => {
    const r = await stop([{ name: 'a', locked: 'above' }, { name: 'b', locked: 'inside' }, { name: 'c' }]);
    leftAndTold(r, ['a', 'b'], 'rights');
    assert.ok(r.ms <= WHOLE_LIMIT_MS, `${r.ms} ms`);
  });

  it('tells it when nobody can say whether it is gone', LIMIT, async () => {
    const r = await stop([{ name: 'a', refuse: {}, lookFails: 'EIO' }, { name: 'b' }]);
    leftAndTold(r, ['a'], 'the look fails');
    assert.ok(r.ms <= WHOLE_LIMIT_MS, `${r.ms} ms`);
  });

  it('has one time limit for all folders together, and tries and tells each', LIMIT, async () => {
    const r = await stop([{ name: 'a', refuse: { code: 'ENOTEMPTY' } }, { name: 'b', refuse: {} }, { name: 'c', refuse: { code: 'EBUSY' } }]);
    leftAndTold(r, ['a', 'b', 'c'], 'three folders');
    assert.deepEqual(Object.keys(r.tries), ['a', 'b', 'c']);
    assert.ok(r.ms <= WHOLE_LIMIT_MS, `${r.ms} ms for three folders`);
  });

  it('does not let it keep another folder from being removed, also one that needs more than one try', LIMIT, async () => {
    const r = await stop([{ name: 'stuck', refuse: { code: 'ENOTEMPTY' } }, { name: 'easy' }, { name: 'slow', refuse: { code: 'EBUSY', tries: 2 } }]);
    leftAndTold(r, ['stuck'], 'one of three');
    assert.ok(r.ms <= WHOLE_LIMIT_MS, `${r.ms} ms`);
  });

  it('goes on when nobody is to be told or being told fails', LIMIT, async () => {
    const r = await stop([{ name: 'a', refuse: { code: 'EACCES' }, stays: 'nobody' }, { name: 'b', refuse: { code: 'EACCES' }, stays: 'throws' }, { name: 'c' }]);
    endedWith(r);
    assert.deepEqual([r.left, r.told.map((t) => t.folder)], [['a', 'b'], ['b']]);
  });
});

describe('a stop signal at any moment of a real removal', () => {
  it(`leaves nothing, or tells what stays after all the time was used, in ${RACES} runs`, LIMIT, async (t) => {
    const runs = await Promise.all(Array.from({ length: RACES }, async (_, i) => {
      // One big folder or three smaller ones; from "just begun" to about when it is done.
      const folders = Array.from({ length: i % 3 === 0 ? 3 : 1 }, (_x, n): Folder => ({ name: `f${n}`, files: i % 3 === 0 ? 700 : 2_000, removal: 'under way' }));
      const afterMs = (i % 15) * 20;
      return { afterMs, r: await stop(folders, {}, 'SIGINT', afterMs) };
    }));
    const during = runs.filter(({ r }) => r.underWay > 0).length;
    t.diagnostic(`${during} of ${RACES} signals came during the removal; ${runs.filter(({ r }) => r.left.length > 0).length} runs left something`);
    assert.ok(during > 0, 'no signal came during a removal');
    for (const { afterMs, r } of runs) {
      if (r.left.length === 0) allGone(r, `after ${afterMs} ms`);
      else {
        leftAndTold(r, r.left, `after ${afterMs} ms`);
        assert.ok(r.ms >= 4_000, `gave up after only ${r.ms} ms: ${JSON.stringify(r)}`);
      }
    }
  });
});
