/**
 * What: Tests the hidden working folder in the target of "case init", "case
 *   encrypt" and "case rekey": something that is put into it while the
 *   command runs, one an earlier run left that cannot be removed, and a
 *   removal that fails while a run takes back what it did.
 * Why: What lies in that folder becomes the case. An entry of someone else
 *   must not get into it unseen; and trouble with the folder must neither
 *   leave key shares behind nor block the next try.
 * Security/quality: Everything happens at known points. The whole folder of
 *   a run is compared before and after.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { checkSeal } from '../src/casecrypt.ts';
import { cliMessages } from '../src/messages.ts';
import { type Bases, type Command, COMMANDS, each, makeBases, NO_LOCKING, NO_SIGNALS, Place, removeBases } from './support/place.ts';
import { rights } from './support/placerun.ts';

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 300_000 } as const;
/** A working folder as an earlier run leaves it when it is ended hard. */
const LEFT = '.ptp-move-11111111-2222-4333-8444-555555555555';

let bases: Bases;
before(async () => {
  bases = await makeBases();
}, LIMIT);
after(() => removeBases());

/** A folder for one run of a command (test helper). */
const place = (command: Command): Promise<Place> => Place.make(command, command === 'rekey' ? bases.locked : bases.plain);

describe('something that comes into the working folder while a case is placed', () => {
  for (const command of COMMANDS) {
    it(`stops "case ${command}", is named, and gets into no case`, LIMIT, async () => {
      const all = ['place-built', 'place-shares'].flatMap((at) => ['mine.txt', '.mine', '._mine.txt', '._case.json', 'keys/mine.txt', 'signatures/mine.txt'].map((name) => ({ at, name })));
      await each(all, ({ at, name }) => `${name} at ${at}`, async ({ at, name }) => {
        const lang = at === 'place-built' ? 'en' : 'de';
        const p = await place(command);
        const state = p.state();
        const r = await p.run({ lang, acts: [{ at, act: { kind: 'in-work', name, text: 'mine' } }] });
        assert.notEqual(r.code, 0, 'no success');
        assert.ok(!r.points.some((x) => x.name === 'place-ready'), 'nothing is put in place');
        assert.ok(r.err.includes(join(...name.split('/'))), `the message names it: ${r.err}`);
        assert.match(r.err, lang === 'de' ? /ein anderes Programm/u : /another program/u);
        p.unchanged(state, 'everything is as before');
      });
    });

    it(`stops "case ${command}", too, when it changes a file or comes while the entries move up`, LIMIT, async () => {
      const all = [
        ['a changed file', { acts: [{ at: 'place-shares', act: { kind: 'in-work', name: 'case.json', text: ' ' } }] }, 'case.json'],
        ['a changed bit, with the size as before', { acts: [{ at: 'place-shares', act: { kind: 'flip-in-work', name: 'log.age' } }] }, 'log.age'],
        ['a late file', { during: [{ when: 'after', step: 'link', path: 'case\\.json$', act: { kind: 'in-work', name: 'late.txt', text: 'mine' } }] }, 'late.txt'],
      ] as const;
      await each(all, ([what]) => what, async ([, extra, name]) => {
        const p = await place(command);
        const state = p.state();
        const r = await p.run(extra);
        assert.notEqual(r.code, 0, 'no success');
        assert.ok(!r.points.some((x) => x.name === 'place-ready'), 'the case does not get ready');
        assert.ok(r.err.includes(name), `the message names it: ${r.err}`);
        p.unchanged(state, 'everything is as before');
      });
    });
  }
});

describe('a working folder of an earlier run that cannot be removed', () => {
  /** Puts such a folder into the target and gives its path (test helper). */
  function leave(p: Place): string {
    const left = join(p.target, LEFT);
    mkdirSync(join(left, 'items'), { recursive: true });
    writeFileSync(join(left, '.incomplete'), '');
    writeFileSync(join(left, 'items', 'old.age'), 'old');
    return left;
  }
  /** The next try after the cause is gone (test helper). */
  async function nextTry(p: Place): Promise<void> {
    const r = await p.run();
    assert.equal(r.code, 0, r.err);
    await p.finished('the next try');
    assert.equal(existsSync(join(p.target, LEFT)), false, 'the old folder is gone');
  }

  for (const command of COMMANDS) {
    it(`stops "case ${command}" with its place named and no marker left, and the next try works`, LIMIT, async () => {
      await each(['en', 'de'] as const, (lang) => lang, async (lang) => {
        const p = await place(command);
        const left = leave(p);
        const state = p.state();
        const r = await p.run({ lang, fails: [{ step: '^rm$', path: `${LEFT}.items$` }] });
        assert.notEqual(r.code, 0);
        assert.deepEqual(r.points.map((x) => x.name).filter((n) => n.startsWith('place-')), [], 'the case is not even begun');
        p.unchanged(state, 'everything is as before, without a marker');
        assert.ok(r.err.includes(cliMessages(lang).encryptNotPlaced(`${join(left, 'items')} (EIO)`)), r.err);
        await nextTry(p);
      });
    });

    it(`stops "case ${command}" the same way when the system does not let it go`, { ...LIMIT, skip: NO_LOCKING }, async () => {
      const p = await place(command);
      const left = leave(p);
      rights(join(left, 'items'), 0o555);
      const r = await p.run();
      assert.notEqual(r.code, 0);
      assert.equal(existsSync(join(p.target, '.incomplete')), false, 'no marker is left');
      assert.equal(readFileSync(join(left, 'items', 'old.age'), 'utf8'), 'old');
      assert.ok(r.err.includes(left), `its place is named: ${r.err}`);
      assert.ok(!r.err.includes(cliMessages('en').cannotRead(command === 'init' ? p.target : p.original, '').slice(0, 40)), `the original is not blamed: ${r.err}`);
      rights(left, 0o755);
      const again = await p.run();
      assert.equal(again.code, 0, again.err);
      assert.equal((await checkSeal(p.target)).ok, true, 'the next try works');
    });

    it(`does not forget it: after a removal of "case ${command}" that went half way, the next try clears it or names it`, { ...LIMIT, skip: NO_LOCKING }, async () => {
      const p = await place(command);
      const left = leave(p);
      rights(join(left, 'items'), 0o555);
      assert.notEqual((await p.run()).code, 0);
      rights(left, 0o755);
      const again = await p.run();
      assert.ok(!existsSync(left) || again.err.includes(LEFT), `it stays in the new case, and nobody is told: ${again.err}`);
    });

    it(`keeps the marker and says so if "case ${command}" cannot even take that back`, LIMIT, async () => {
      const p = await place(command);
      leave(p);
      const state = p.state();
      const r = await p.run({ fails: [{ step: '^rm$', path: `${LEFT}.items$` }, { step: '^rm$', path: 'new.\\.incomplete$' }] });
      assert.notEqual(r.code, 0);
      const now = p.state();
      assert.ok(now['cases/deep/new/.incomplete'] !== undefined, 'the marker is there');
      delete now['cases/deep/new/.incomplete'];
      assert.deepEqual(now, state, 'everything else is as before');
      assert.match(r.err, /unfinished/u);
      assert.ok(r.err.includes(p.target) && r.err.includes('.incomplete'), r.err);
      // What the message advises: the marker goes by hand.
      rmSync(join(p.target, '.incomplete'));
      await nextTry(p);
    });
  }
});

describe('a removal that fails while a run is taken back', () => {
  /** The steps that fail: the working folder's removal, or that of an entry that was already in place. */
  const ways = [
    ['the working folder', 'place-shares', '\\.ptp-move-[0-9a-f-]+$', /^(?:\.incomplete|\.ptp-move-[0-9a-f-]+)$/u],
    ['an entry in place', 'place-ready', 'new.case\\.json$', /./u],
  ] as const;
  for (const command of COMMANDS) {
    it(`leaves no key share of "case ${command}" all the same, keeps the marker and says so`, LIMIT, async () => {
      await each(ways, ([what]) => what, async ([, point, path, left]) => {
        const p = await place(command);
        const r = await p.run({ failPoint: point, fails: [{ step: '^(?:rm|unlink)$', path }] });
        assert.equal(r.points.at(-1)?.name, point);
        stuck(p, r.err, left);
      });
    });

    it(`does the same when "case ${command}" is stopped`, { ...LIMIT, skip: NO_SIGNALS }, async () => {
      await each(ways, ([what]) => what, async ([, point, path, left]) => {
        const p = await place(command);
        const r = await p.stop({ holdPoint: point, fails: [{ step: '^(?:rm|unlink)Sync$', path }] });
        assert.deepEqual([r.code, r.signal], [130, null], r.err);
        stuck(p, r.err, left);
      });
    });
  }

  /** Shows what must hold whatever could not be removed (test helper). */
  function stuck(p: Place, err: string, left: RegExp): void {
    assert.equal(existsSync(join(p.folder, 'handout')), false, 'the key shares are gone, with their folder');
    assert.deepEqual(readdirSync(p.temp), [], 'no plain text is left');
    const names = readdirSync(p.target);
    assert.ok(names.includes('.incomplete'), 'the marker is there');
    assert.ok(names.length > 1, 'something could not be removed');
    for (const n of names) assert.match(n, left);
    assert.ok(err.includes(p.target) && err.includes('.incomplete'), `the folder and its marker are named: ${err}`);
    assert.doesNotMatch(err, /was taken back/u);
    if (p.command === 'rekey') assert.equal(existsSync(join(p.original, '.lock')), false, 'the original is not locked any more');
  }
});
