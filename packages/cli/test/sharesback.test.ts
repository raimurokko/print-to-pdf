/**
 * What: Tests the folder for key shares of "case init", "case encrypt" and
 *   "case rekey": which rights it and the folders above it get and get back,
 *   that something that is no folder is refused, and what happens when the
 *   folder is exchanged for another one while the command runs.
 * Why: After a failure the tool must not change a folder that is not the one
 *   it wrote into, nor say that the key shares are gone when they only went
 *   somewhere else.
 * Security/quality: Rights are compared with the sticky and group bits. The
 *   exchanges happen at known points, never after a wait. Windows has no such
 *   rights; there only what does not need them is looked at.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { chmodSync, chownSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { cliMessages } from '../src/messages.ts';
import { type Bases, type Command, COMMANDS, each, makeBases, NO_SIGNALS, Place, removeBases, SHARE_COUNT, sharesTo } from './support/place.ts';
import type { Act } from './support/placerun.ts';

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 300_000 } as const;
const NO_RIGHTS = process.platform === 'win32' ? 'no such rights on Windows' : false;

let bases: Bases;
before(async () => {
  bases = await makeBases();
}, LIMIT);
after(() => removeBases());

/** A folder for one run of a command (test helper). */
const place = (command: Command, shares?: string): Promise<Place> => Place.make(command, command === 'rekey' ? bases.locked : bases.plain, shares === undefined ? {} : { shares });

/** The rights of an entry, with the sticky and group bits (test helper). */
const rightsOf = (path: string): string => (statSync(path).mode & 0o7777).toString(8);

/** What the message says when everything was taken back, in both languages (test helper). */
const ALL_BACK = { en: /was taken back/u, de: /wurde zurückgenommen/u } as const;

describe('a folder for key shares that is exchanged while a case is placed', () => {
  /** What another program does, how the folder was before, and where the key shares are then. */
  const ways: ReadonlyArray<readonly [what: string, before: (p: Place) => void, act: (p: Place) => Act, went: (p: Place) => string]> = [
    ['moved away, with a private one in its place', (p) => folder(p.shares, 0o755), (p) => ({ kind: 'exchange', path: p.shares, to: join(p.folder, 'went'), mode: 0o700 }), (p) => join(p.folder, 'went')],
    ['a link that then leads to a private one', (p) => {
      folder(join(p.folder, 'real'), 0o755);
      folder(join(p.folder, 'private'), 0o700);
      writeFileSync(join(p.folder, 'private', 'mine.txt'), 'mine');
      mkdirSync(join(p.folder, 'handout'));
      symlinkSync(join(p.folder, 'real'), p.shares, 'junction');
    }, (p) => ({ kind: 'swap', path: p.shares, to: join(p.folder, 'private') }), (p) => join(p.folder, 'real')],
    ['moved away for good', (p) => folder(p.shares, 0o755), (p) => ({ kind: 'exchange', path: p.shares, to: join(p.folder, 'went') }), (p) => join(p.folder, 'went')],
    ['made by the run and moved away', () => undefined, (p) => ({ kind: 'exchange', path: p.shares, to: join(p.folder, 'went'), mode: 0o700 }), (p) => join(p.folder, 'went')],
  ];
  /** Makes a folder with these rights, whatever the process's mask is (test helper). */
  function folder(path: string, mode: number): void {
    mkdirSync(path, { recursive: true });
    chmodSync(path, mode);
  }

  /** Shows that the user is told where key shares may be, and that nothing of someone else's changed (test helper). */
  function told(p: Place, err: string, went: string, lang: 'de' | 'en'): void {
    const shares = readdirSync(went).filter((n) => /-share-\d+-of-\d+\.json$/u.test(n));
    assert.equal(shares.length, SHARE_COUNT, 'they are still in the folder that went away');
    for (const n of shares) assert.ok(err.includes(join(p.shares, n)), `${n} is named: ${err}`);
    assert.match(p.words(err), lang === 'de' ? /Teilschlüssel/u : /key share/u);
    assert.doesNotMatch(err, ALL_BACK[lang]);
    assert.deepEqual(readdirSync(p.target), ['.incomplete'], 'the target stays marked and has nothing else');
    assert.deepEqual(readdirSync(p.temp), [], 'no plain text is left');
    for (const other of [p.shares, join(p.folder, 'private')]) {
      if (!existsSync(join(other, 'mine.txt'))) continue;
      assert.deepEqual(readdirSync(other), ['mine.txt'], 'nothing is put into or taken from the other folder');
      if (NO_RIGHTS === false) assert.equal(rightsOf(other), '700', 'and it stays private');
    }
  }

  for (const command of COMMANDS) {
    it(`leaves the other folder alone and is told when "case ${command}" fails`, LIMIT, async () => {
      await each(ways, ([what]) => what, async ([, prepare, act, went]) => {
        const p = await place(command);
        prepare(p);
        const lang = command === 'encrypt' ? 'de' : 'en';
        const r = await p.run({ lang, acts: [{ at: 'place-shares', act: act(p) }], failPoint: 'place-shares' });
        assert.notEqual(r.code, 0);
        told(p, r.err, went(p), lang);
      });
    });

    it(`leaves the other folder alone and is told when "case ${command}" is stopped`, { ...LIMIT, skip: NO_SIGNALS }, async () => {
      await each(ways, ([what]) => what, async ([, prepare, act, went]) => {
        const p = await place(command);
        prepare(p);
        const lang = command === 'encrypt' ? 'en' : 'de';
        const r = await p.stop({ lang, acts: [{ at: 'place-shares', act: act(p) }], holdPoint: 'place-shares' });
        assert.deepEqual([r.code, r.signal], [130, null], r.err);
        told(p, r.err, went(p), lang);
      });
    });
  }
});

describe('the rights of the folder for key shares', () => {
  it('come back after a failure and a stop, with the sticky and the group bit', { ...LIMIT, skip: NO_RIGHTS }, async (t) => {
    const all = COMMANDS.flatMap((command) => [0o1777, 0o2770, 0o755].flatMap((mode) => (['fails', 'stops'] as const).map((how) => ({ command, mode, how }))));
    await each(all, ({ command, mode, how }) => `${command} ${how}, ${mode.toString(8)}`, async ({ command, mode, how }) => {
      const p = await place(command);
      mkdirSync(p.shares, { recursive: true });
      // The group bit can only be set for a group the user is in.
      chownSync(p.shares, -1, process.getgid?.() ?? -1);
      chmodSync(p.shares, mode);
      if (rightsOf(p.shares) !== mode.toString(8)) return t.diagnostic(`this system does not keep ${mode.toString(8)}`);
      const state = p.state();
      if (how === 'fails') assert.notEqual((await p.run({ failPoint: 'place-shares' })).code, 0);
      else assert.equal((await p.stop({ holdPoint: 'place-shares' })).code, 130);
      p.unchanged(state, 'everything is as before, the rights too');
    });
  });

  it('do not come back while a key share may be left in it', { ...LIMIT, skip: NO_RIGHTS }, async () => {
    const all = COMMANDS.flatMap((command) => (['fails', 'stops'] as const).map((how) => ({ command, how })));
    await each(all, ({ command, how }) => `${command} ${how}`, async ({ command, how }) => {
      const p = await place(command);
      mkdirSync(p.shares, { recursive: true });
      chmodSync(p.shares, 0o755);
      const acts = [{ at: 'place-shares', act: { kind: 'change-share', index: 1, text: 'changed by someone else' } }] as const;
      if (how === 'fails') assert.notEqual((await p.run({ acts, failPoint: 'place-shares' })).code, 0);
      else assert.equal((await p.stop({ acts, holdPoint: 'place-shares' })).code, 130);
      assert.equal(p.shareFiles().length, 1, 'the changed one stays');
      assert.equal(rightsOf(p.shares), '700', 'and only the user can read it');
    });
  });

  it('are private for every folder the run makes on the way', { ...LIMIT, skip: NO_RIGHTS }, async () => {
    await each(COMMANDS, (c) => c, async (command) => {
      const p = await place(command, join('one', 'two', 'shares'));
      const r = await p.run();
      assert.equal(r.code, 0, r.err);
      await p.finished(command);
      for (const path of ['one', join('one', 'two'), join('one', 'two', 'shares')]) assert.equal(rightsOf(join(p.folder, path)), '700', path);
    });
  });
});

describe('something for key shares that is no folder', () => {
  for (const command of COMMANDS) {
    it(`is refused by "case ${command}" before any plain text is made, with that reason, and stays as it is`, LIMIT, async () => {
      const kinds: ReadonlyArray<readonly [string, (p: Place) => string]> = [
        ['a file', (p) => join(p.folder, 'notes.txt')],
        // A link to a file needs a special right on Windows.
        ...(process.platform === 'win32' ? [] : [['a link to a file', (p: Place) => {
          symlinkSync(join(p.folder, 'notes.txt'), join(p.folder, 'way'));
          return join(p.folder, 'way');
        }] as const]),
      ];
      await each(kinds.flatMap((kind) => (['en', 'de'] as const).map((lang) => [kind, lang] as const)), ([[what], lang]) => `${what} ${lang}`, async ([[, at], lang]) => {
        const p = await place(command);
        writeFileSync(join(p.folder, 'notes.txt'), 'mine');
        if (NO_RIGHTS === false) chmodSync(join(p.folder, 'notes.txt'), 0o644);
        const out = at(p);
        const state = p.state();
        const r = await p.run({ lang, protect: sharesTo(out) });
        assert.notEqual(r.code, 0, 'refused');
        p.unchanged(state, 'nothing is made or changed');
        assert.deepEqual(r.temporary.filter((n) => n.startsWith('ptp-')), [], 'no folder for plain text was ever made');
        assert.deepEqual(r.points.map((x) => x.name), [], 'no step was begun');
        assert.ok(r.err.includes(cliMessages(lang).cryptProblem('shares-folder', `${out} (ENOTDIR)`)), r.err);
        assert.doesNotMatch(r.err, /-share-\d+-of-/u, 'no key share is blamed');
      });
    });

    it(`stops "case ${command}" and keeps its rights when it comes only while the command runs`, LIMIT, async () => {
      const p = await place(command);
      const state = p.state();
      const r = await p.run({ acts: [{ at: 'place-built', act: { kind: 'write', path: p.shares, text: 'mine' } }, ...(NO_RIGHTS === false ? [{ at: 'place-built', act: { kind: 'rights', path: p.shares, mode: 0o644 } } as const] : [])] });
      assert.notEqual(r.code, 0);
      assert.equal(readFileSync(p.shares, 'utf8'), 'mine');
      if (NO_RIGHTS === false) assert.equal(rightsOf(p.shares), '644');
      const now = p.state();
      for (const n of ['handout', 'handout/shares']) delete now[n];
      assert.deepEqual(now, state, 'everything else is as before');
      assert.ok(r.err.includes(cliMessages('en').cryptProblem('shares-folder', `${p.shares} (ENOTDIR)`)), r.err);
    });
  }
});

describe('a drive that numbers a file only with its first content', () => {
  for (const command of COMMANDS) {
    it(`keeps no half key share when "case ${command}" stops in the middle of writing one`, LIMIT, async () => {
      await each([1, 2, SHARE_COUNT], (n) => `key share ${n}`, async (cutShare) => {
        const p = await place(command);
        const state = p.state();
        const r = await p.run({ numberedLate: true, cutShare });
        assert.notEqual(r.code, 0);
        assert.ok(!r.points.some((x) => x.name === 'place-shares'), 'cut while it was written');
        p.unchanged(state, 'everything is as before');
        assert.match(r.err, ALL_BACK.en);
      });
    });

    it(`takes a new case of "case ${command}"`, LIMIT, async () => {
      const p = await place(command);
      const r = await p.run({ numberedLate: true });
      assert.equal(r.code, 0, r.err);
      await p.finished(command);
    });
  }
});
