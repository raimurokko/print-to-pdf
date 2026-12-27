/**
 * What: Tests "case init", "case encrypt" and "case rekey" on a drive where a
 *   Mac keeps a "._" file beside every file and folder (FAT, exFAT): the new
 *   case is whole, a failure or a stop at any step takes everything back, and
 *   a "._" file of someone else stays.
 * Why: These files come and go without the tool doing anything. Taken for
 *   someone else's they stop every run on such a drive; taken for the tool's
 *   own without proof, a file of the user's could be lost.
 * Security/quality: The drive is a model (see drives.ts), so this runs on
 *   every system. The whole folder of a run is compared before and after, and
 *   the steps are counted in a clean run first.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { initCase } from '../src/case.ts';
import { type Bases, type Command, COMMANDS, each, type Extra, lastStep, makeBases, NO_SIGNALS, opening, Place, removeBases, SHARE_COUNT } from './support/place.ts';
import type { Report } from './support/placerun.ts';

/** Longest time for one test; each normally takes well under a minute. */
const LIMIT = { timeout: 300_000 } as const;

let bases: Bases;
before(async () => {
  bases = await makeBases();
}, LIMIT);
after(() => removeBases());

/** A folder for one run of a command (test helper). */
const place = (command: Command): Promise<Place> => Place.make(command, command === 'rekey' ? bases.locked : bases.plain);

/** The new case and the key shares lie on such a drive (test helper). */
const onDrive = (p: Place, along = true): Extra => ({ macDrive: { roots: [join(p.folder, 'cases'), join(p.folder, 'handout')], along } });

/** Shows that the new case is whole, also for "case check", and that each entry has its "._" file but none of the run's own is left (test helper). */
async function whole(p: Place, r: Report, why: string): Promise<void> {
  assert.equal(r.code, 0, `${why}: ${r.err}`);
  await p.finished(why);
  const check = await p.other(['case', 'check', p.target]);
  assert.equal(check.code, 0, `${why}: ${check.err}`);
  const names = readdirSync(p.target);
  const own = names.filter((n) => !n.startsWith('._'));
  assert.ok(own.includes('case.json') && own.includes('seal.jsonl'), own.join(', '));
  assert.deepEqual(names.filter((n) => n.startsWith('._')).sort(), own.map((n) => `._${n}`).sort(), `${why}: a "._" file for each entry and no other`);
  for (const n of own) assert.equal(readFileSync(join(p.target, `._${n}`), 'utf8'), `beside ${n}`, why);
}

/** Shows that a run failed and left everything as it was, "._" files included (test helper). */
function takenBack(r: { code: number | null; err: string }, p: Place, state: Record<string, string>, code?: number): void {
  if (code === undefined) assert.notEqual(r.code, 0, 'refused');
  else assert.equal(r.code, code, r.err);
  p.unchanged(state, 'everything is as before');
}

describe('a new case on a drive with "._" files', () => {
  for (const command of COMMANDS) {
    it(`is made by "case ${command}" and passes its check`, LIMIT, async () => {
      await each([true, false], (along) => `"._" files ${along ? 'go' : 'do not go'} along`, async (along) => {
        const p = await place(command);
        await whole(p, await p.run(onDrive(p, along)), command);
      });
    });

    it(`is taken back by "case ${command}", whichever step fails, and the next try works`, LIMIT, async () => {
      // Files that do not go along take steps of the tool's own; these are
      // the same for all three commands.
      for (const along of command === 'encrypt' ? [true, false] : [true]) {
        const done = await place(command);
        const clean = await done.run(onDrive(done, along));
        assert.equal(clean.code, 0, clean.err);
        const last = lastStep(clean, done);
        const own = readdirSync(done.target).filter((n) => !n.startsWith('._')).length;
        assert.ok(last >= own + 2 * SHARE_COUNT + 5, `${last} steps for ${own} entries`);
        let retry: Place | undefined;
        await each(clean.steps.slice(0, last), (s) => `step ${s.n} (${s.name} ${done.words(s.path)})`, async (s) => {
          const p = await place(command);
          const state = p.state();
          const r = await p.run({ ...onDrive(p, along), failStep: s.n });
          assert.ok(r.steps.length >= s.n, 'the step was reached');
          takenBack(r, p, state);
          if (s.n === last) retry = p;
        });
        const again = retry as Place;
        await whole(again, await again.run(onDrive(again, along)), 'the next try');
      }
    });

    it(`is taken back by "case ${command}" at every point and in the middle of a key share, too`, LIMIT, async () => {
      const all: Array<[string, Extra]> = [...['place-claimed', 'place-built', 'place-shares', 'place-ready'].map((failPoint): [string, Extra] => [failPoint, { failPoint }]), ['half a key share', { cutShare: 2 }]];
      await each(all, ([what]) => what, async ([, fault]) => {
        const p = await place(command);
        const state = p.state();
        takenBack(await p.run({ ...onDrive(p), ...fault }), p, state);
      });
    });

    it(`is taken back by "case ${command}" on a stop signal at any step`, { ...LIMIT, skip: NO_SIGNALS }, async () => {
      const done = await place(command);
      const clean = await done.run(onDrive(done));
      assert.equal(clean.code, 0, clean.err);
      await each(clean.steps.slice(0, lastStep(clean, done) - 1), (s) => `step ${s.n} (${s.name} ${done.words(s.path)})`, async (s) => {
        const p = await place(command);
        const state = p.state();
        takenBack(await p.stop({ ...onDrive(p), holdStep: s.n }), p, state, 130);
      });
    });

    it(`does not take the place of a "._" file that was in the target of "case ${command}"`, LIMIT, async () => {
      await each(['._case.json', '._seal.jsonl'], (name) => name, async (name) => {
        const p = await place(command);
        mkdirSync(p.target, { recursive: true });
        writeFileSync(join(p.target, name), 'mine');
        const state = p.state();
        const r = await p.run(onDrive(p));
        takenBack(r, p, state);
        assert.equal(readFileSync(join(p.target, name), 'utf8'), 'mine');
        assert.ok(r.err.includes(join(p.target, name)), `the message names it: ${r.err}`);
      });
    });
  }
});

describe('an opened or moved case on a drive with "._" files', () => {
  it('is refused and taken back, as it always was; without them it works', LIMIT, async () => {
    const all: Array<[string, (p: Place) => string[]]> = [
      ['case open', (p) => ['case', 'open', p.original, p.target, ...opening]],
      ['case migrate', (p) => ['case', 'migrate', join(p.folder, 'older'), p.target]],
    ];
    await each(all, ([what]) => what, async ([, args]) => {
      const p = await place('rekey');
      await initCase(join(p.folder, 'older'), { title: 'An older case' });
      // An opening is noted in the case and in the settings, so these change.
      const rest = (): Record<string, string> => Object.fromEntries(Object.entries(p.state()).filter(([n]) => !/^(?:original|home)(?:\/|$)/u.test(n)));
      const state = rest();
      const r = await p.other(args(p), onDrive(p));
      assert.notEqual(r.code, 0, 'refused');
      assert.ok(r.err.includes('._.incomplete'), r.err);
      assert.deepEqual(rest(), state, 'nothing is left in the target');
      const without = await p.other(args(p));
      assert.equal(without.code, 0, without.err);
      assert.ok(readdirSync(p.target).includes('case.json'));
    });
  });
});
