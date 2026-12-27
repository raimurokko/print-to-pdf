/**
 * What: Tests that "case encrypt" and "case rekey" never make the new case in
 *   the one it is made from, however its folder is spelled or reached, and
 *   that the old case may still lie, hidden, in the folder of the new one.
 * Why: The tool itself advises to delete the old case once the new one is
 *   checked. A new case inside it would be lost with it.
 * Security/quality: The refusal has to come before any plain text is made and
 *   leave the original byte for byte, so the whole folder of a run is
 *   compared. What a file system cannot show is skipped with the reason.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, rmdirSync, statSync, symlinkSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { cliMessages } from '../src/messages.ts';
import { type Bases, each, makeBases, Place, removeBases, stateOf, type Where } from './support/place.ts';

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 300_000 } as const;
const COMMANDS = ['encrypt', 'rekey'] as const;
type Command = (typeof COMMANDS)[number];

let bases: Bases;
before(async () => {
  bases = await makeBases();
}, LIMIT);
after(() => removeBases());

/** A folder for one run of a command (test helper). */
const place = (command: Command, where: Where = {}): Promise<Place> => Place.make(command, command === 'rekey' ? bases.locked : bases.plain, where);

/** One way to a folder in the original: where the target lies in the run's folder, and what is made before (test helper). */
type Way = readonly [what: string, target: string, prepare?: (p: Place) => void];

/** Runs a command for each way and shows that it is refused with its own words before anything is made (test helper). */
async function refusedFor(command: Command, ways: readonly Way[]): Promise<void> {
  const all = ways.flatMap((way) => (['en', 'de'] as const).map((lang) => [way, lang] as const));
  await each(all, ([[what], lang]) => `${what} (${lang})`, async ([[, target, prepare], lang]) => {
    const p = await place(command, { target });
    prepare?.(p);
    const state = p.state();
    const r = await p.run({ lang });
    assert.notEqual(r.code, 0, 'refused');
    p.unchanged(state, 'nothing is made or changed, the original least of all');
    assert.deepEqual(r.temporary.filter((n) => n.startsWith('ptp-')), [], 'no folder for plain text was ever made');
    assert.deepEqual(r.points.map((x) => x.name), [], 'no step was begun');
    assert.ok(r.err.includes(cliMessages(lang).cryptProblem('target-inside', p.target)), r.err);
  });
}

/** Makes a link in the run's folder; "to" need not be there yet (test helper). */
const link = (to: string) => (p: Place): void => symlinkSync(join(p.folder, ...to.split('/')), join(p.folder, 'way'), 'junction');

/** Whether this folder takes two names for one (test helper). */
function sameName(p: Place, one: string, other: string): boolean {
  const path = join(p.folder, one);
  mkdirSync(path);
  try {
    return existsSync(join(p.folder, other));
  } finally {
    rmdirSync(path);
  }
}

describe('a target in the original', () => {
  for (const command of COMMANDS) {
    it(`is refused by "case ${command}" before anything is made`, LIMIT, async () => {
      await refusedFor(command, [
        ['the original itself', 'original'],
        ['a new folder in it', join('original', 'new')],
        ['a folder two missing ones deep', join('original', 'one', 'two', 'new')],
        ['an empty folder in it', join('original', 'empty'), (p) => mkdirSync(p.target)],
        ['a hidden folder in it', join('original', '.new')],
        ['a link to it', 'way', link('original')],
        ['a new folder behind a link to it', join('way', 'one', 'new'), link('original')],
        ['a link to a folder that is still missing in it', 'way', link('original/new')],
        ['the same, and a folder below', join('way', 'one'), link('original/new')],
      ]);
    });

    it(`is refused by "case ${command}" in another spelling`, LIMIT, async (t) => {
      const probe = await place(command);
      if (!sameName(probe, 'probe', 'PROBE')) return t.skip('this file system keeps upper and lower case apart');
      await refusedFor(command, [
        ['the original', 'ORIGINAL'],
        ['a new folder in it', join('Original', 'new')],
      ]);
    });

    it(`is refused by "case ${command}" by the number of its folder`, { ...LIMIT, skip: process.platform === 'darwin' ? false : 'only a Mac has such paths' }, async () => {
      const p = await place(command);
      const { dev, ino } = statSync(p.original, { bigint: true });
      const target = `/.vol/${dev}/${ino}/new`;
      assert.ok(existsSync(dirname(target)), 'this system knows the path');
      const state = p.state();
      const plan = p.plan();
      const r = await p.other(plan.args.slice(0, plan.args.indexOf('--no-timestamp')).map((a) => (a === p.target ? target : a)));
      assert.notEqual(r.code, 0, 'refused');
      p.unchanged(state, 'nothing is made or changed');
      assert.deepEqual(r.temporary.filter((n) => n.startsWith('ptp-')), [], 'no folder for plain text was ever made');
      assert.ok(r.err.includes(cliMessages('en').cryptProblem('target-inside', `${target} (EINVAL)`)), r.err);
    });
  }

  it('is told in the JSON output, too', LIMIT, async () => {
    await each(COMMANDS, (c) => c, async (command) => {
      const p = await place(command, { target: join('original', 'new') });
      const state = p.state();
      const r = await p.run({ json: true });
      assert.notEqual(r.code, 0);
      p.unchanged(state, 'nothing is made or changed');
      const events = r.out.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as { event?: string; message?: string });
      assert.ok(events.some((e) => e.event === 'error' && e.message?.includes(cliMessages('en').cryptProblem('target-inside', p.target))), r.out);
    });
  });
});

describe('a target outside the original', () => {
  for (const command of COMMANDS) {
    it(`is taken by "case ${command}" beside it with a similar name, and with the original hidden in it`, LIMIT, async () => {
      const ways: ReadonlyArray<readonly [string, Where]> = [
        ['a similar name', { target: 'original-new' }],
        ['the original hidden in the target', { target: 'both', original: join('both', '.old') }],
        ['the original hidden deeper in the target', { target: 'both', original: join('both', '.old', 'case') }],
      ];
      await each(ways, ([what]) => what, async ([, where]) => {
        const p = await place(command, where);
        const before = stateOf(p.original);
        const r = await p.run();
        assert.equal(r.code, 0, r.err);
        await p.finished(command);
        if (command === 'encrypt') assert.deepEqual(stateOf(p.original), before, 'the original is as before');
      });
    });
  }
});
