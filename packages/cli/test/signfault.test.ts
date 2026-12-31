/**
 * What: Tests what is left when making a signing key fails or is cut off: at
 *   every point, at every file step (before it, after it, and halfway through
 *   writing), when taking back fails, and when another run writes meanwhile.
 *   For "case sign" and "case init"; the older folder layout with failures
 *   only.
 * Why: A key file without a statement locks a case for good. So a run must
 *   leave either nothing of the key, or enough to finish it.
 * Security/quality: Temporary folders and settings folders only; no network.
 *   A cut is a copy of the folder at that moment: exactly what is on the disk
 *   if the run ends there. A process that really ends is in signstop.test.ts.
 */
import './support/ownhome.ts';
import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname } from 'node:path';
import { changed, contents, failure, FOREIGN, KEY_FILE, LAYOUTS, type Layout, newKey, newPath, NO_LINKS, NO_LOCKING, type Point, pointsOf, REAL_FS, reasonOf, refused, removeAll, type SignFs, type SignHooks, TestCase, caseSign } from './support/signing.ts';
import { type Fault, type Step as FileStep, watched } from './support/journalfs.ts';
import { type Command, type Ending, ENDINGS, saysWhy, shows, start, usable } from './support/signsteps.ts';

after(removeAll);

const COMMANDS: readonly Command[] = ['sign', 'init'];
const injected = (what: string): Error => Object.assign(new Error(`EIO: injected at ${what}`), { code: 'EIO' });

/**
 * What: Runs the command that makes the key.
 * Why: "case sign" and "case init" make a key by the same steps, so one
 *   test covers both.
 * Security/quality: Every hook is passed in by code, never through an
 *   option of the tool.
 */
const makeKey = (c: TestCase, command: Command, hooks: SignHooks): Promise<unknown> => (command === 'init' ? c.init({ signed: true, hooks }) : c.sign({ hooks }));

/**
 * What: Shows that no half-made case.json lies beside the real one.
 * Why: It is written under a name of its own first, and nobody would ever
 *   clear it away later.
 * Security/quality: Looks for the ending of the name, whatever its random
 *   part is.
 */
function noNewCaseJson(c: TestCase): void {
  const names = existsSync(c.dir) ? readdirSync(c.dir) : [];
  assert.deepEqual(names.filter((n) => n.startsWith('.case.json.')), [], 'no new case.json is left beside the real one');
}

/** The file steps, by what they are for; paths decide, so more steps of the same kind do no harm. */
const STEPS = {
  'making the folder "casekey"': { step: 'mkdirSync', is: (path: string) => basename(path) === 'casekey' },
  'writing the key file': { step: 'writeFileSync', is: (path: string) => basename(dirname(path)) === 'casekey' },
  'writing the new case.json': { step: 'writeFileSync', is: (path: string) => basename(path).includes('case.json') },
  'putting case.json in place': { step: 'renameSync', is: (_from: string, to?: string) => basename(to ?? '') === 'case.json' },
  'removing the key file': { step: 'rmSync', is: (path: string) => basename(dirname(path)) === 'casekey' },
  'removing the folder "casekey"': { step: 'rmdirSync', is: (path: string) => basename(path) === 'casekey' },
} as const satisfies Record<string, { step: keyof SignFs; is: (path: string, to?: string) => boolean }>;
type Step = keyof typeof STEPS;
type When = 'before' | 'half' | 'after';

/**
 * What: File steps of which one fails, the first time it is taken: before
 *   anything is done, after all is done, or (writing) with half of the bytes
 *   on the disk, as when the disk is full.
 * Why: An error says nothing certain about what is on the disk.
 * Security/quality: All other steps are the real ones. "hit" tells whether the
 *   step was taken at all, so a test cannot pass without its failure.
 */
function failing(name: Step, when: When): { fs: SignFs; hit: () => boolean } {
  let hit = false;
  const { step, is } = STEPS[name];
  const real = REAL_FS[step] as (...args: unknown[]) => void;
  const fails = (...args: unknown[]): void => {
    if (hit || !(is as (a: string, b?: string) => boolean)(String(args[0]), typeof args[1] === 'string' ? args[1] : undefined)) return real(...args);
    hit = true;
    if (when === 'after') real(...args);
    if (when === 'half') {
      const data = args[1] as Uint8Array;
      real(args[0], data.subarray(0, Math.floor(data.length / 2)), args[2]);
    }
    throw injected(`${name}, ${when}`);
  };
  return { fs: { ...REAL_FS, [step]: fails }, hit: () => hit };
}

/** Every failure of a file step while the key is made, and how it must end. */
const FAULTS: ReadonlyArray<readonly [Step, When, Ending]> = [
  ['making the folder "casekey"', 'before', 'before'],
  ['making the folder "casekey"', 'after', 'before'],
  ['writing the key file', 'before', 'before'],
  ['writing the key file', 'half', 'before'],
  ['writing the key file', 'after', 'before'],
  ['writing the new case.json', 'before', 'finish'],
  ['writing the new case.json', 'half', 'finish'],
  ['writing the new case.json', 'after', 'finish'],
  ['putting case.json in place', 'before', 'finish'],
  ['putting case.json in place', 'after', 'whole'],
];

for (const layout of LAYOUTS) {
  for (const command of COMMANDS) {
    describe(`making a key fails: case ${command} (${layout})`, () => {
      for (const point of pointsOf(layout)) {
        it(`at the point ${point}: ends as "${ENDINGS[point].failed}"`, async () => {
          const { c, before } = await start(layout, command);
          const error = await failure(makeKey(c, command, { pause: (at) => (at === point ? Promise.reject(injected(at)) : Promise.resolve()) }), point);
          saysWhy(ENDINGS[point].failed, c, command, error);
          noNewCaseJson(c);
          await shows(ENDINGS[point].failed, c, command, before, point);
        });
      }

      for (const [name, when, ending] of FAULTS) {
        it(`${name}, ${when === 'half' ? 'halfway' : `${when} the step`}: ends as "${ending}"`, async () => {
          const { c, before } = await start(layout, command);
          const { fs, hit } = failing(name, when);
          const error = await failure(makeKey(c, command, { fs }), name);
          assert.ok(hit(), 'the step was taken');
          saysWhy(ending, c, command, error);
          noNewCaseJson(c);
          await shows(ending, c, command, before);
        });
      }

      it('and the key file cannot be taken back: it counts as a run cut short', async () => {
        const { c, before } = await start(layout, command);
        const { fs, hit } = failing('removing the key file', 'before');
        await failure(makeKey(c, command, { fs, pause: (at) => (at === 'sign-key-written' ? Promise.reject(injected(at)) : Promise.resolve()) }), 'taking back');
        assert.ok(hit(), 'the step was taken');
        await shows('cut', c, command, before);
      });

      for (const [name, when] of [['removing the key file', 'after'], ['removing the folder "casekey"', 'before'], ['removing the folder "casekey"', 'after']] as const) {
        it(`and taking back fails at ${name}, ${when} the step: at most the empty folder is left`, async () => {
          const { c, before } = await start(layout, command);
          const { fs, hit } = failing(name, when);
          await failure(makeKey(c, command, { fs, pause: (at) => (at === 'sign-key-written' ? Promise.reject(injected(at)) : Promise.resolve()) }), 'taking back');
          assert.ok(hit(), 'the step was taken');
          assert.equal(c.hasKeyFile, false);
          if (command === 'init') return;
          assert.deepEqual(changed(before, contents(c.dir)).filter((n) => n !== 'casekey'), []);
          await usable(c);
        });
      }
    });
  }
}

describe('storing the statement fails (folder)', () => {
  /** Whether a step works on the statement of this run (test helper). */
  const onStatement = (step: FileStep): boolean => step.op === 'writeFile' && /^signatures\/\d+\.json$/u.test(step.path);
  const FAILS: Readonly<Record<string, (step: FileStep) => Fault | undefined>> = {
    'the folder "signatures" cannot be made': (s) => (s.op === 'mkdir' && s.path === 'signatures' ? { at: 'before', code: 'EACCES' } : undefined),
    'the statement cannot be written': (s) => (onStatement(s) ? { at: 'before', code: 'EACCES' } : undefined),
    'the statement stays empty': (s) => (onStatement(s) ? { at: 'empty', code: 'ENOSPC' } : undefined),
    'half of the statement is written': (s) => (onStatement(s) ? { at: 'half', code: 'ENOSPC' } : undefined),
    'the statement is whole, but writing it reports an error': (s) => (onStatement(s) ? { at: 'after', code: 'EIO' } : undefined),
  };
  for (const command of COMMANDS) {
    for (const [what, fault] of Object.entries(FAILS)) {
      it(`case ${command}, and ${what}: nothing of it is left, nor the key or a folder the run made`, async () => {
        const { c, before } = await start('folder', command);
        let hit = false;
        const plan = { fault: (s: FileStep) => {
          const found = hit ? undefined : fault(s);
          hit ||= found !== undefined;
          return found;
        } };
        const { error } = await watched(c.dir, plan, () => makeKey(c, command, {}));
        assert.ok(hit, 'the step was taken');
        assert.ok(error !== undefined, 'the run fails');
        saysWhy('before', c, command, error);
        assert.equal(existsSync(c.path('signatures')), false, 'the folder is gone');
        await shows('before', c, command, before);
      });
    }
  }

  it('a folder "signatures" that was there before stays, with what is in it', async () => {
    for (const file of [undefined, 'remarks.txt']) {
      const c = await TestCase.make('folder');
      mkdirSync(c.path('signatures'));
      if (file !== undefined) writeFileSync(c.path(`signatures/${file}`), 'not a statement');
      const before = contents(c.dir);
      const { error } = await watched(c.dir, { fault: FAILS['half of the statement is written'] as (s: FileStep) => Fault | undefined }, () => c.sign());
      assert.ok(error !== undefined, 'the run fails');
      await shows('before', c, 'sign', before);
    }
  });

  it('the folder "signatures" is write-protected: nothing is left', { skip: NO_LOCKING }, async () => {
    const c = await TestCase.make('folder');
    mkdirSync(c.path('signatures'));
    const before = contents(c.dir);
    chmodSync(c.path('signatures'), 0o555);
    try {
      saysWhy('before', c, 'sign', await failure(c.sign(), 'the run'));
    } finally {
      chmodSync(c.path('signatures'), 0o755);
    }
    await shows('before', c, 'sign', before);
  });

  it('a file lies in the place of the folder "signatures": it stays, and nothing else is left', async () => {
    const c = await TestCase.make('folder');
    const before = contents(c.dir);
    const pause = async (at: Point): Promise<void> => {
      if (at === 'sign-statement-made') writeFileSync(c.path('signatures'), 'not a folder');
    };
    saysWhy('before', c, 'sign', await failure(c.sign({ hooks: { pause } }), 'the run'));
    assert.equal(readFileSync(c.path('signatures'), 'utf8'), 'not a folder');
    rmSync(c.path('signatures'));
    await shows('before', c, 'sign', before);
  });
});

describe('moving the version with the statement into the storage fails (ocfl)', () => {
  /**
   * What: Runs the command with one failure: the rename that puts a version
   *   into its object reports an error, before or after it was done. With
   *   "blind" the system cannot tell afterwards whether the version is there.
   * Why: An error of a rename says nothing certain about what is on the disk.
   *   If the version is there, the key file must stay, or nobody could ever
   *   explain the statement in it.
   * Security/quality: Every other step is the real one. "hit" and "asked" tell
   *   that the failures were met, so the test cannot pass without them.
   */
  const run = async (c: TestCase, command: Command, at: 'before' | 'after', blind = false): Promise<Error> => {
    let version: string | undefined;
    let asked = false;
    const fault = (s: FileStep): Fault | undefined => {
      if (version === undefined && s.op === 'rename' && /^ocfl\/(?:.*\/)?v\d+$/u.test(s.to ?? '')) {
        version = s.to;
        return { at, code: 'EIO' };
      }
      if (!blind || version === undefined || s.kind !== 'read' || s.path !== version) return undefined;
      asked = true;
      return { at: 'before', code: 'EIO' };
    };
    const { error } = await watched(c.dir, { fault }, () => makeKey(c, command, {}));
    assert.ok(version !== undefined, 'a version was moved');
    assert.equal(asked, blind, 'the tool looked for the version, and could not tell');
    assert.ok(error !== undefined, 'the run fails');
    return error;
  };

  for (const command of COMMANDS) {
    it(`case ${command}, and the version is not there: the key is taken back`, async () => {
      const { c, before } = await start('ocfl', command);
      saysWhy('before', c, command, await run(c, command, 'before'));
      await shows('before', c, command, before);
    });

    for (const blind of [false, true]) {
      it(`case ${command}, and the version is there${blind ? ', but the system cannot tell' : ''}: the key file stays, and "case sign" finishes the key`, async () => {
        const { c, before } = await start('ocfl', command);
        const error = await run(c, command, 'after', blind);
        assert.equal(c.hasKeyFile, true, 'the key file stays');
        saysWhy('finish', c, command, error);
        await shows('finish', c, command, before, 'sign-version-moved');
      });
    }
  }
});

describe('making a key is cut off (ocfl)', () => {
  for (const command of COMMANDS) {
    // One run gives the state at every point; it is made once, by the first
    // test that needs it, so an error in it is an error of the tests.
    let states: Promise<{ at: Map<Point, TestCase>; order: Point[]; before: Record<string, string> }> | undefined;
    const cuts = (): NonNullable<typeof states> =>
      (states ??= (async () => {
        const { c, before } = await start('ocfl', command);
        const at = new Map<Point, TestCase>();
        const order: Point[] = [];
        const pause = async (point: Point): Promise<void> => {
          order.push(point);
          at.set(point, await c.copy());
        };
        await makeKey(c, command, { pause });
        return { at, order, before };
      })());

    it(`case ${command} passes every point once, in their order`, async () => {
      assert.deepEqual((await cuts()).order, pointsOf('ocfl'));
    });

    for (const point of pointsOf('ocfl')) {
      it(`case ${command} at the point ${point}: ends as "${ENDINGS[point].cut}"`, async () => {
        const { at, before } = await cuts();
        const c = at.get(point);
        assert.ok(c !== undefined, 'the run passed this point');
        await shows(ENDINGS[point].cut, c, command, before, point);
      });
    }
  }
});

describe('someone else is at work while a key is made', () => {
  for (const layout of LAYOUTS) {
    it(`case.json is changed: it stays as it was changed, and no new one is left (${layout})`, async () => {
      const { c } = await start(layout, 'sign');
      const other = new TextEncoder().encode(`${JSON.stringify({ ...(JSON.parse(new TextDecoder().decode(c.json)) as object), title: 'Hafen Süd' }, null, 2)}\n`);
      const pause = async (at: Point): Promise<void> => {
        if (at === 'sign-case-json-written') c.json = other;
      };
      const error = await failure(c.sign({ hooks: { pause } }), 'the run');
      assert.equal(reasonOf(error), 'finish-later');
      assert.deepEqual(c.json, other, 'the change is not overwritten');
      assert.equal(c.hasKeyFile, true, 'the key file stays, as a statement needs it');
      noNewCaseJson(c);
    });

    for (const command of COMMANDS) {
      for (const [what, foreign] of [['an empty file', new Uint8Array()], ['a file', FOREIGN]] as const) {
        it(`case ${command}: ${what} is put in the place of the key file before the run writes its own, and stays (${layout})`, async () => {
          // Only once the checks are done: a file that was there before is refused by them.
          const { c } = await start(layout, command);
          const pause = async (at: Point): Promise<void> => {
            if (at === 'sign-checked') c.putKeyFile(foreign);
          };
          const error = await failure(makeKey(c, command, { pause }), 'the run');
          saysWhy('before', c, command, error);
          assert.equal(((command === 'init' ? error.cause : error) as NodeJS.ErrnoException).code, 'EEXIST', 'it fails because the file is there');
          assert.deepEqual(new Uint8Array(readFileSync(c.path(KEY_FILE))), new Uint8Array(foreign), 'not a byte of it is gone');
        });
      }

      it(`case ${command}: a link to the run's own key file is put in its place; the link and the file stay (${layout})`, { skip: NO_LINKS }, async () => {
        const { c } = await start(layout, command);
        const elsewhere = newPath('own.age');
        let own: Uint8Array = new Uint8Array();
        const pause = async (at: Point): Promise<void> => {
          if (at !== 'sign-statement-made') return;
          own = new Uint8Array(readFileSync(c.path(KEY_FILE)));
          renameSync(c.path(KEY_FILE), elsewhere);
          symlinkSync(elsewhere, c.path(KEY_FILE));
          throw injected(at);
        };
        const error = await failure(makeKey(c, command, { pause }), 'the run');
        assert.equal(reasonOf(error), command === 'init' ? 'init-key-left' : 'cut-short');
        assert.equal(contents(c.dir)[KEY_FILE], `link ${elsewhere}`, 'the link stays');
        assert.deepEqual(new Uint8Array(readFileSync(elsewhere)), own, 'and so does the file');
      });
    }
  }
});

describe('while a key is made (ocfl)', () => {
  it('another run writes a note: the first run fails and takes its key back, the case is whole and can be signed', async () => {
    const { c } = await start('ocfl', 'sign');
    const error = await failure(c.sign({ hooks: { pause: async (at) => (at === 'sign-statement-made' ? c.note() : undefined) } }), 'the first run');
    saysWhy('before', c, 'sign', error);
    assert.equal(c.hasKeyFile, false);
    assert.equal((await c.state()).lines.length, 3, 'the note stays');
    await usable(c);
  });

  it('another run signs the case: the first run fails and leaves the key of the other one', async () => {
    const { c } = await start('ocfl', 'sign');
    let other: string | undefined;
    const pause = async (at: Point): Promise<void> => {
      if (at === 'sign-checked') other = (await c.sign()).fingerprint;
    };
    await failure(c.sign({ hooks: { pause } }), 'the first run');
    assert.ok(other !== undefined);
    const found = await c.check();
    assert.deepEqual([found.ok, found.signatures?.fingerprint], [true, other]);
    assert.deepEqual([(await c.sign()).fingerprint, (await c.pin())?.fingerprint], [other, other]);
  });

  it('something else is put in the place of its key file: a run that fails leaves that alone', async () => {
    const { c } = await start('ocfl', 'sign');
    const foreign = new TextEncoder().encode('put here by someone else');
    const pause = async (at: Point): Promise<void> => {
      if (at !== 'sign-statement-made') return;
      c.putKeyFile(foreign);
      throw injected(at);
    };
    await failure(c.sign({ hooks: { pause } }), 'the run');
    assert.deepEqual(new Uint8Array(readFileSync(c.path(KEY_FILE))), foreign);
  });
});

for (const layout of LAYOUTS) {
  describe(`making a key (${layout})`, () => {
    it('leaves a folder "casekey" that was there before, with what is in it', async () => {
      for (const file of [undefined, 'remarks.txt']) {
        const c = await TestCase.make(layout);
        mkdirSync(c.path('casekey'));
        if (file !== undefined) writeFileSync(c.path(`casekey/${file}`), 'not a key');
        const before = contents(c.dir);
        await failure(c.sign({ hooks: { pause: (at) => (at === 'sign-key-written' ? Promise.reject(injected(at)) : Promise.resolve()) } }), 'the run');
        await shows('before', c, 'sign', before);
      }
    });

    it('is refused if the folder "casekey" is a link, and nothing is written behind it', { skip: NO_LINKS }, async () => {
      const c = await TestCase.make(layout);
      const elsewhere = newPath('elsewhere');
      mkdirSync(elsewhere);
      symlinkSync(elsewhere, c.path('casekey'));
      assert.equal(reasonOf(await refused(c, () => c.sign(), 'case sign')), 'damaged');
      assert.deepEqual(readdirSync(elsewhere), [], 'nothing is written outside the case');
    });

    it('is refused if case.json has a signing field of the wrong form, and nothing is written', async () => {
      const { publicKey } = newKey('any').signing;
      const wrong: readonly unknown[] = [null, 'text', {}, { alg: 'none', publicKey }, { alg: 'slh-dsa-sha2-128s' }, { alg: 'slh-dsa-sha2-128s', publicKey: 'short' }];
      for (const signed of [false, true]) {
        for (const signing of wrong) {
          const c = await TestCase.make(layout, { signed });
          c.json = new TextEncoder().encode(`${JSON.stringify({ ...(JSON.parse(new TextDecoder().decode(c.json)) as object), signing }, null, 2)}\n`);
          assert.equal(reasonOf(await refused(c, () => c.sign(), 'case sign')), 'damaged', JSON.stringify(signing));
        }
      }
    });

    it('does not begin if a check fails first', async () => {
      const steps: string[] = [];
      const counting = Object.fromEntries(Object.entries(REAL_FS).map(([name, real]) => [name, (...args: unknown[]) => (steps.push(name), (real as (...a: unknown[]) => void)(...args))])) as unknown as SignFs;
      const points: Point[] = [];
      const hooks: SignHooks = { fs: counting, pause: async (at) => void points.push(at) };
      const weak = await TestCase.make(layout);
      assert.equal(reasonOf(await refused(weak, () => weak.sign({ passphrase: 'short', hooks }), 'a weak passphrase')), 'weak-passphrase');
      const known = await TestCase.make(layout);
      const { caseId, lines } = await known.state();
      await known.remember(caseSign.pinAt(newKey(caseId).fingerprint, lines, true));
      await refused(known, () => known.sign({ hooks }), 'a case this device knows as signed');
      if (layout === 'ocfl') {
        const strange = await TestCase.make(layout);
        await strange.putLogFiles(new Map([['stamps/9.tsr', Uint8Array.of(1)]]));
        await refused(strange, () => strange.sign({ hooks }), 'a file that belongs to no line');
      }
      assert.deepEqual([steps, points], [[], []]);
    });
  });
}
