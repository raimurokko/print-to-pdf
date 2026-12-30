/**
 * What: Tests a stop signal at every place of making a signing key, and the
 *   sudden end of the process, each in a process of its own: at the points and
 *   during the file steps that are never waited for. The states of the disk
 *   between the points are in signstates.test.ts. Only what the run itself
 *   made is taken back.
 * Why: Ctrl+C is the usual way a run ends early. The user must be left with a
 *   case as before, or with one that "case sign" finishes, and be told which.
 * Security/quality: Temporary folders and settings folders only; no network.
 *   At most two such processes at a time; each gets a short list of variables.
 */
import './support/ownhome.ts';
import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { FOREIGN, KEY_FILE, LAYOUTS, NO_LINKS, NO_SIGNALS, type Point, pointsOf, removeAll } from './support/signing.ts';
import { ENDINGS, shows, start } from './support/signsteps.ts';
import { CODES, ended, RUNS, saidIn, stopped, stoppedAt, told } from './support/signstop.ts';

after(removeAll);

/** With somebody who is told what became of the key, and without. */
const LISTENERS = [['', false], [', and nobody listens', true]] as const;

describe('a stop signal while a key is made', { concurrency: 2, skip: NO_SIGNALS }, () => {
  for (const layout of LAYOUTS) {
    for (const [command, signal] of RUNS) {
      for (const [how, silent] of LISTENERS) {
        for (const point of pointsOf(layout)) {
          const ending = ENDINGS[point].failed;
          it(`case ${command} (${layout}) at the point ${point}${how}: ends as "${ending}"`, async () => {
            const { c, before } = await start(layout, command);
            const r = await stoppedAt(c, command, point, signal, { silent });
            ended(r, CODES[signal]);
            told(r, ending, silent, point === 'sign-checked');
            await shows(ending, c, command, before, point);
          });
        }
      }
    }
  }

  /** The file steps that are never waited for, and the next point, at which a signal is handled. */
  const DURING: ReadonlyArray<readonly [step: string, next: Point]> = [
    ['making the folder "casekey"', 'sign-key-written'],
    ['writing the key file', 'sign-key-written'],
    ['writing the new case.json', 'sign-case-json-written'],
    ['putting case.json in place', 'sign-case-json-placed'],
  ];
  /** Those of the clean-up itself; the first signal comes at the point, a second one during the step. */
  const CLEANING: typeof DURING = [
    ['removing the key file', 'sign-key-written'],
    ['removing the folder "casekey"', 'sign-key-written'],
    ['removing the new case.json', 'sign-case-json-written'],
  ];
  for (const layout of LAYOUTS) {
    for (const [command, signal] of RUNS) {
      for (const [how, silent] of LISTENERS) {
        for (const [step, next] of [...DURING, ...CLEANING]) {
          const ending = ENDINGS[next].failed;
          it(`case ${command} (${layout}) while ${step}${how}: ends as "${ending}"`, async () => {
            const { c, before } = await start(layout, command);
            const second = CLEANING.some(([s]) => s === step);
            const r = await stopped(c, command, { point: next, during: step, silent }, `at ${next}`, second ? signal : undefined);
            assert.ok(r.out.includes(`during ${step}\n`), r.out);
            ended(r, second ? CODES[signal] : CODES.SIGINT);
            told(r, ending, silent);
            await shows(ending, c, command, before, next);
          });
        }
      }
    }
  }

  for (const layout of LAYOUTS) {
    for (const command of ['sign', 'init'] as const) {
      for (const point of ['sign-key-written', 'sign-statement-made'] as const) {
        it(`case ${command} (${layout}) at the point ${point}, and the key file cannot be removed: says that it is left`, async () => {
          const { c, before } = await start(layout, command);
          const r = await stoppedAt(c, command, point, 'SIGINT', { keepsKeyFile: true });
          ended(r, CODES.SIGINT);
          assert.deepEqual(saidIn(r), ['left']);
          await shows('cut', c, command, before, point);
        });
      }
    }
  }

  it('closing the terminal counts as one, too', async () => {
    const { c, before } = await start('ocfl', 'sign');
    const r = await stoppedAt(c, 'sign', 'sign-key-written', 'SIGHUP');
    ended(r, CODES.SIGHUP);
    assert.deepEqual(saidIn(r), ['taken-back']);
    await shows('before', c, 'sign', before);
  });
});

/** What can lie in the place of the run's key file, made from that file; the run did not make any of it. */
const SWAPS: Readonly<Record<string, (file: string) => void>> = {
  'another file': (file) => writeFileSync(file, FOREIGN),
  'an empty file': (file) => writeFileSync(file, ''),
  'a file of the same length with one other byte': (file) => {
    const data = readFileSync(file);
    data[data.length - 1] = (data[data.length - 1] as number) ^ 1;
    writeFileSync(file, data);
  },
  'the beginning of the run\'s own file': (file) => writeFileSync(file, readFileSync(file).subarray(0, 100)),
  'the run\'s own file and more behind it': (file) => writeFileSync(file, Buffer.concat([readFileSync(file), FOREIGN])),
  'a folder': (file) => {
    rmSync(file);
    mkdirSync(file);
    writeFileSync(join(file, 'inside.txt'), FOREIGN);
  },
};

/** Everything below a name: the bytes of a file, or those of the file in a folder (test helper). */
const bytesAt = (path: string): Buffer => readFileSync(statSync(path).isDirectory() ? join(path, 'inside.txt') : path);

describe('a stop signal takes back only what the run made', { concurrency: 2, skip: NO_SIGNALS }, () => {
  const cases = LAYOUTS.flatMap((layout) => LISTENERS.map(([how, silent]) => [layout, how, silent] as const));
  for (const [layout, how, silent] of cases) {
    for (const [what, swap] of Object.entries(SWAPS)) {
      it(`${what} put in the place of its key file stays (${layout}${how})`, async () => {
        const { c } = await start(layout, 'sign');
        const file = c.path(KEY_FILE);
        let left: Buffer = Buffer.alloc(0);
        const r = await stoppedAt(c, 'sign', 'sign-key-written', 'SIGINT', { silent }, () => {
          // A new file in its place, not the same one with other bytes.
          const own = readFileSync(file);
          renameSync(file, `${c.base}-own.age`);
          writeFileSync(file, own);
          swap(file);
          left = bytesAt(file);
        });
        ended(r, CODES.SIGINT);
        assert.deepEqual(bytesAt(file), left, 'not a byte of it is gone');
        assert.deepEqual(saidIn(r), silent ? [] : ['left']);
      });
    }

    it(`a link to the run's own file, put in its place, stays, and so does the file (${layout}${how})`, { skip: NO_LINKS }, async () => {
      const { c } = await start(layout, 'sign');
      const [file, elsewhere] = [c.path(KEY_FILE), `${c.base}-own.age`];
      let left: Buffer = Buffer.alloc(0);
      const r = await stoppedAt(c, 'sign', 'sign-key-written', 'SIGINT', { silent }, () => {
        left = readFileSync(file);
        renameSync(file, elsewhere);
        symlinkSync(elsewhere, file);
      });
      ended(r, CODES.SIGINT);
      assert.deepEqual([readFileSync(file), readFileSync(elsewhere)], [left, left]);
      assert.deepEqual(saidIn(r), silent ? [] : ['left']);
    });

    it(`a key file someone else made before the run could make its own stays (${layout}${how})`, async () => {
      // An empty file could also be the beginning of the run's own.
      for (const foreign of [Buffer.from(FOREIGN), Buffer.alloc(0)]) {
        for (const at of ['at sign-checked', 'at the error']) {
          const { c } = await start(layout, 'sign');
          const waits = at === 'at sign-checked';
          const r = await stopped(c, 'sign', waits ? { point: 'sign-checked', silent } : { raced: foreign.toString(), silent }, at, 'SIGINT', () => (waits ? c.putKeyFile(foreign) : undefined));
          ended(r, CODES.SIGINT, at);
          assert.deepEqual(saidIn(r), [], at);
          assert.deepEqual([existsSync(c.path(KEY_FILE)), readFileSync(c.path(KEY_FILE))], [true, foreign], at);
        }
      }
    });

    it(`the folder "casekey" stays if it was there before or something else is in it (${layout}${how})`, async () => {
      for (const when of ['before', 'meanwhile']) {
        for (const name of when === 'before' ? [undefined, 'remarks.txt'] : ['remarks.txt']) {
          const { c } = await start(layout, 'sign');
          const put = (): void => {
            mkdirSync(c.path('casekey'), { recursive: true });
            if (name !== undefined) writeFileSync(c.path(`casekey/${name}`), FOREIGN);
          };
          if (when === 'before') put();
          const r = await stoppedAt(c, 'sign', 'sign-key-written', 'SIGINT', { silent }, when === 'before' ? undefined : put);
          ended(r, CODES.SIGINT);
          assert.deepEqual([c.hasKeyFile, existsSync(c.path('casekey'))], [false, true], when);
          if (name !== undefined) assert.deepEqual(readFileSync(c.path(`casekey/${name}`)), Buffer.from(FOREIGN));
          assert.deepEqual(saidIn(r), silent ? [] : ['taken-back']);
        }
      }
    });
  }
});

describe('a process that ends without warning while a key is made', { concurrency: 2 }, () => {
  for (const command of ['sign', 'init'] as const) {
    for (const point of ['sign-key-written', 'sign-version-moved', 'sign-inventory-placed'] as const) {
      it(`case ${command} at the point ${point}: ends as "${ENDINGS[point].cut}"`, async () => {
        const { c, before } = await start('ocfl', command);
        const { out } = await stoppedAt(c, command, point, 'SIGKILL');
        assert.ok(!out.includes('stop '), 'nothing could be taken back');
        await shows(ENDINGS[point].cut, c, command, before, point);
      });
    }
  }
});
