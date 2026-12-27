/**
 * What: Tests that "case init", "case encrypt" and "case rekey" never write
 *   key shares into the new case or into the case it is made from, however
 *   the folder is spelled or reached, and also if it is changed while the
 *   command runs; and that folders beside or above a case stay allowed.
 * Why: Whoever passes a case on would pass on the means to open it, and
 *   nothing in the case would show that.
 * Security/quality: A refusal has to come before anything is made, so the
 *   whole folder of a run is compared and folders for plain text are looked
 *   for. Exchanges happen at known points of the run, never after a wait.
 *   What a file system cannot show is skipped with the reason.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import fs, { existsSync, lstatSync, mkdirSync, rmdirSync, statSync, symlinkSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { dirname, join, parse, sep } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { liesIn } from '../src/caseinside.ts';
import { cliMessages } from '../src/messages.ts';
import { type Bases, type Command, COMMANDS, each, makeBases, Place, removeBases, sharesTo, type Where } from './support/place.ts';
import type { Report } from './support/placerun.ts';

/** Longest time for one test; each normally takes well under half a minute. */
const LIMIT = { timeout: 300_000 } as const;
/** What the message has to say: that shares must not lie in the case, and to choose a folder outside. */
const SAYS = { en: [/key shares/iu, /outside/iu], de: [/Teilschlüssel/u, /außerhalb/u] } as const;
/** What helps if the folder does lie outside: making it before the run. */
const ADVICE = { en: /make it yourself first/iu, de: /vorher selbst an/u } as const;
/** The commands that have an original. */
const WITH_ORIGINAL = ['encrypt', 'rekey'] as const;

let bases: Bases;
before(async () => {
  bases = await makeBases();
}, LIMIT);
after(() => removeBases());

/** A folder for one run of a command (test helper). */
const place = (command: Command, where: Where = {}): Promise<Place> => Place.make(command, command === 'rekey' ? bases.locked : bases.plain, where);

/** Makes a link to a folder, which need not be there yet, and gives its path (test helper). */
function link(p: Place, to: string): string {
  const path = join(p.folder, 'way');
  symlinkSync(to, path, 'junction');
  return path;
}

/** Shows that a run was refused for its folder for key shares before anything was made (test helper). */
function refused(r: Report, p: Place, state: Record<string, string>, lang: 'de' | 'en' = 'en'): void {
  assert.notEqual(r.code, 0, 'refused');
  p.unchanged(state, 'nothing is made or changed');
  assert.deepEqual(r.temporary.filter((n) => n.startsWith('ptp-')), [], 'no folder for plain text was ever made');
  assert.deepEqual(r.points.map((x) => x.name), [], 'no step was begun');
  for (const words of SAYS[lang]) assert.match(p.words(r.err), words);
}

/** One spelling of a forbidden folder; "prepare" may make what it needs, and gives the folder. */
type Way = readonly [what: string, folder: (p: Place) => string];

/** Runs a command once for each way and expects the refusal (test helper). */
async function refusedFor(command: Command, ways: readonly Way[], where: Where = {}): Promise<void> {
  await each(ways, ([what]) => what, async ([, folder]) => {
    const p = await place(command, where);
    const out = folder(p);
    const state = p.state();
    refused(await p.run({ protect: sharesTo(out) }), p, state);
  });
}

/** Makes the target as an empty folder, which a new case may use (test helper). */
function withTarget(p: Place): string {
  mkdirSync(p.target, { recursive: true });
  return p.target;
}

/** Makes only the folder above the target (test helper). */
function withParent(p: Place): string {
  mkdirSync(dirname(p.target), { recursive: true });
  return dirname(p.target);
}

/** Whether the file system takes two names for one, tried in the folder where the test runs (test helper). */
function sameName(p: Place, one: string, other: string): boolean {
  const path = join(p.folder, one);
  mkdirSync(path);
  try {
    return existsSync(join(p.folder, other));
  } finally {
    rmdirSync(path);
  }
}

describe('key shares in the new case', () => {
  for (const command of COMMANDS) {
    it(`are refused by "case ${command}" before anything is made`, LIMIT, async () => {
      await refusedFor(command, [
        ['the target, not there yet', (p) => p.target],
        ['a folder in it, not there yet', (p) => join(p.target, 'shares')],
        ['a folder deep in it', (p) => join(p.target, 'items', 'a', 'shares')],
        ['the target, there and empty', (p) => withTarget(p)],
        ['a folder in the target that is there', (p) => join(withTarget(p), 'shares')],
        ['a hidden folder in the target', (p) => {
          mkdirSync(join(withTarget(p), '.shares'));
          return join(p.target, '.shares');
        }],
        ['a way with ".." that leads into the target', (p) => [p.folder, 'cases', '..', 'cases', 'deep', 'new', 'x', '..', 'shares'].join(sep)],
        ['a link to the target', (p) => link(p, withTarget(p))],
        ['a folder behind a link to the target', (p) => join(link(p, withTarget(p)), 'shares')],
        ['a link to the target that is not there yet', (p) => link(p, p.target)],
        ['a folder behind such a link', (p) => join(link(p, p.target), 'shares')],
        ['a link to a folder in the target, both not there yet', (p) => link(p, join(p.target, 'shares'))],
        ['the target, by a link to the folder above it', (p) => join(link(p, withParent(p)), 'new')],
        ['a folder in the target, by a link to the folder above it', (p) => join(link(p, withParent(p)), 'new', 'shares')],
      ]);
    });

    it(`are refused by "case ${command}" when only upper and lower case differ`, LIMIT, async (t) => {
      if (!sameName(await place(command), 'probe', 'PROBE')) return t.skip('this file system keeps upper and lower case apart');
      await refusedFor(command, [
        ['the target, not there yet', (p) => join(p.folder, 'cases', 'deep', 'NEW')],
        ['the target, there', (p) => join(dirname(withTarget(p)), 'NEW')],
        ['a folder in it, not there yet', (p) => join(p.folder, 'cases', 'deep', 'NEW', 'shares')],
        ['a folder in it, the target there', (p) => join(dirname(withTarget(p)), 'New', 'shares')],
        ['no part of the way there yet', (p) => join(p.folder, 'CASES', 'Deep', 'nEw')],
        ['a link in the other case', (p) => link(p, join(p.folder, 'CASES', 'DEEP', 'NEW'))],
      ]);
    });

    it(`are refused by "case ${command}" when only the Unicode form differs`, LIMIT, async (t) => {
      const [nfc, nfd] = ['Akte Müller'.normalize('NFC'), 'Akte Müller'.normalize('NFD')];
      if (!sameName(await place(command), nfc, nfd)) return t.skip('this file system keeps the Unicode forms apart');
      for (const [is, asked] of [[nfc, nfd], [nfd, nfc]] as const) {
        await refusedFor(command, [
          ['the target, not there yet', (p) => join(p.folder, 'cases', asked)],
          ['a folder in it, not there yet', (p) => join(p.folder, 'cases', asked, 'shares')],
          ['the target, there', (p) => join(dirname(withTarget(p)), asked)],
        ], { target: join('cases', is) });
      }
    });

    it(`are refused by "case ${command}" for any other spelling the file system takes for the same`, LIMIT, async (t) => {
      // Letters whose other case is not simply one letter to and fro.
      const pairs = [['Straße', 'STRASSE'], ['Straße', 'STRAẞE'], ['Λόγος', 'ΛΌΓΟΣ'], ['λόγος', 'λόγοσ'], ['caſe', 'case'], ['ﬁle', 'file']] as const;
      const probe = await place(command);
      const same = pairs.filter(([one, other]) => sameName(probe, one, other));
      if (same.length === 0) return t.skip('this file system keeps all of these names apart');
      // All of them are tried, so one failure does not hide the others.
      const ways = same.flatMap(([is, asked]) => [false, true].map((there) => ({ is, asked, there })));
      await each(ways, ({ is, asked, there }) => `${asked} for ${is}, ${there ? 'there' : 'not there yet'}`, async ({ is, asked, there }) => {
        const p = await place(command, { target: join('cases', is) });
        if (there) withTarget(p);
        const state = p.state();
        refused(await p.run({ protect: sharesTo(join(p.folder, 'cases', asked)) }), p, state);
      });
    });
  }
});

describe('key shares in the original', () => {
  for (const command of WITH_ORIGINAL) {
    /** A folder every such case has. */
    const inner = command === 'encrypt' ? 'ocfl' : 'items';
    it(`are refused by "case ${command}" before anything is made`, LIMIT, async () => {
      await refusedFor(command, [
        ['the original', (p) => p.original],
        ['a folder of its own', (p) => {
          assert.ok(existsSync(join(p.original, inner)), `${inner} is there`);
          return join(p.original, inner);
        }],
        ['a folder deep in it, not there yet', (p) => join(p.original, 'ocfl', 'new', 'shares')],
        ['a new folder in it', (p) => join(p.original, 'shares')],
        ['a way with ".." that leads into it', (p) => [p.folder, 'tmp', '..', 'original', 'shares'].join(sep)],
        ['a link to it', (p) => link(p, p.original)],
        ['a link to a folder in it', (p) => link(p, join(p.original, inner))],
        ['a link to a folder in it that is not there yet', (p) => link(p, join(p.original, 'shares'))],
        ['a new folder behind a link to it', (p) => join(link(p, p.original), 'shares')],
        ['a folder in it, by a link to the folder above it', (p) => join(link(p, p.folder), 'original', inner)],
      ]);
    });

    it(`are refused by "case ${command}" when only upper and lower case differ`, LIMIT, async (t) => {
      if (!sameName(await place(command), 'probe', 'PROBE')) return t.skip('this file system keeps upper and lower case apart');
      await refusedFor(command, [
        ['the original', (p) => join(p.folder, 'ORIGINAL')],
        ['a folder of its own', (p) => join(p.folder, 'Original', inner.toUpperCase())],
        ['a new folder in it', (p) => join(p.folder, 'Original', 'shares')],
      ]);
    });
  }
});

describe('a folder for key shares whose place is hard to tell', () => {
  for (const command of COMMANDS) {
    it(`is found behind a relative link in a linked folder by "case ${command}" before anything is made`, { ...LIMIT, skip: process.platform === 'win32' ? 'such links need a special right on Windows' : false }, async () => {
      // "x/l" leads two folders deeper, so ".." in the inner link starts there.
      const way = (p: Place, to: string): string => {
        mkdirSync(join(p.folder, 'x'));
        mkdirSync(join(p.folder, 'real', 'deep', 'more'), { recursive: true });
        symlinkSync(join('..', 'real', 'deep', 'more'), join(p.folder, 'x', 'l'), 'dir');
        symlinkSync(join('..', '..', '..', to), join(p.folder, 'real', 'deep', 'more', 'rel'), 'dir');
        return join(p.folder, 'x', 'l', 'rel');
      };
      await refusedFor(command, [
        ['the target', (p) => way(p, join('cases', 'deep', 'new'))],
        ['a folder in the target', (p) => join(way(p, join('cases', 'deep', 'new')), 'shares')],
        ...(command === 'init' ? [] : [['a new folder in the original', (p: Place) => way(p, join('original', 'shares'))] as const]),
      ]);
    });

    it(`is refused by "case ${command}" when it is given by the number of a folder`, { ...LIMIT, skip: process.platform === 'darwin' ? false : 'only a Mac has such paths' }, async () => {
      const byNumber = (path: string): string => {
        const { dev, ino } = statSync(path, { bigint: true });
        return `/.vol/${dev}/${ino}`;
      };
      const ways: Way[] = [
        ['the target', (p) => byNumber(withTarget(p))],
        ['a new folder in the target', (p) => `${byNumber(withTarget(p))}/shares`],
        ...(command === 'init' ? [] : [['the original', (p: Place) => byNumber(p.original)], ['a new folder in the original', (p: Place) => `${byNumber(p.original)}/shares`]] as const),
      ];
      await each(ways, ([what]) => what, async ([, folder]) => {
        const p = await place(command);
        const out = folder(p);
        assert.ok(existsSync(out.replace(/\/shares$/u, '')), 'this system knows the path');
        const state = p.state();
        const r = await p.run({ protect: sharesTo(out) });
        assert.notEqual(r.code, 0, 'refused');
        p.unchanged(state, 'nothing is made or changed');
        assert.deepEqual(r.temporary.filter((n) => n.startsWith('ptp-')), [], 'no folder for plain text was ever made');
        assert.deepEqual(r.points.map((x) => x.name), [], 'no step was begun');
        assert.ok(r.err.includes(cliMessages('en').cryptProblem('shares-folder', `${out} (EINVAL)`)), r.err);
      });
    });
  }

  it('counts as in the case where a drive begins, as only that drive knows how it treats names', async (t) => {
    // A drive that takes "AKTE" for "akte", in a folder of one that does not.
    // Mounting one takes special rights, so only its number is changed here.
    const p = await place('init');
    const drive = join(p.folder, 'usb');
    mkdirSync(drive);
    const real = fs.statSync;
    const other = join(p.folder, 'USB');
    t.after(() => {
      Object.assign(fs, { statSync: real });
      syncBuiltinESMExports();
    });
    const statOf = (path: string, options: { bigint: true }): unknown => {
      if (path === other) throw Object.assign(new Error('ENOENT: injected'), { code: 'ENOENT' });
      const info = real(path, options);
      if (path === drive || path.startsWith(`${drive}${sep}`)) info.dev += 1n;
      return info;
    };
    Object.assign(fs, { statSync: statOf });
    syncBuiltinESMExports();
    assert.equal(liesIn(join(drive, 'AKTE', 'shares'), join(drive, 'akte')), true, 'another spelling');
    assert.equal(liesIn(join(drive, 'other', 'shares'), join(drive, 'akte')), false, 'another name');
  });

  it('counts as in the case when nothing tells whether upper and lower case are one', () => {
    // At the root there is no name to ask with. Nothing is made there.
    const root = parse(import.meta.dirname).root;
    const name = `ptp-${randomUUID()}`;
    assert.equal(liesIn(join(root, name.toUpperCase(), 'shares'), join(root, name)), true, 'another spelling');
    assert.equal(liesIn(join(root, `${name}-shares`), join(root, name)), false, 'another name');
  });
});

describe('the refusal of key shares in a case', () => {
  /** The forbidden folders of a command. */
  const folders = (command: Command): Way[] => [['the target', (p) => p.target], ...(command === 'init' ? [] : [['the original', (p: Place) => p.original] as const])];

  it('cannot be switched off', LIMIT, async () => {
    await each(COMMANDS.flatMap((c) => folders(c).map((way) => [c, way] as const)), ([c, [what]]) => `${c}, ${what}`, async ([command, [, folder]]) => {
      const p = await place(command);
      const state = p.state();
      refused(await p.run({ protect: [...sharesTo(folder(p)), '--allow-synced-folder'] }), p, state);
    });
  });

  it('is the same next to a passphrase', LIMIT, async () => {
    await each(COMMANDS, (c) => c, async (command) => {
      const p = await place(command);
      const state = p.state();
      const pass = command === 'rekey' ? '--new-passphrase' : '--passphrase';
      refused(await p.run({ protect: [pass, 'env:NP', '--shares', '2', '--plain-shares', '3', '--shares-out', join(p.target, 'shares')] }), p, state);
    });
  });

  it('is told in German and in the JSON output, too', LIMIT, async () => {
    await each(COMMANDS, (c) => c, async (command) => {
      const p = await place(command);
      const state = p.state();
      const told = await p.run({ lang: 'de', protect: sharesTo(p.target) });
      refused(told, p, state, 'de');
      assert.match(told.err, ADVICE.de);
      const r = await p.run({ json: true, protect: sharesTo(p.target) });
      assert.notEqual(r.code, 0);
      p.unchanged(state, 'nothing is made with JSON output');
      const events = r.out.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as { event?: string; message?: string });
      const message = events.find((e) => e.event === 'error')?.message ?? '';
      for (const words of [...SAYS.en, ADVICE.en]) assert.match(message, words);
    });
  });
});

describe('a folder for key shares that becomes a link into a case while the command runs', () => {
  for (const command of COMMANDS) {
    it(`makes "case ${command}" stop and take everything back`, LIMIT, async () => {
      // All points between the check at the start and the first key share.
      const points = ['place-claimed', 'place-built', ...(command === 'rekey' ? ['place-locked', 'place-compared'] : [])];
      const into: Way[] = [
        ['the target', (p) => p.target],
        ['a new folder in the target', (p) => join(p.target, 'shares')],
        ...(command === 'init' ? [] : [['the original', (p: Place) => p.original], ['a folder in the original', (p: Place) => join(p.original, command === 'encrypt' ? 'ocfl' : 'items')]] as const),
      ];
      // The link takes the place of the folder itself, there or not, or of the one above it.
      const kinds = ['not there before', 'there before', 'the folder above'] as const;
      const all = points.flatMap((at) => into.flatMap((way) => kinds.map((kind) => ({ at, way, kind }))));
      await each(all, ({ at, way: [what], kind }) => `${at}, ${what}, ${kind}`, async ({ at, way: [, folder], kind }) => {
        const p = await place(command);
        if (kind !== 'not there before') mkdirSync(p.shares, { recursive: true });
        const path = kind === 'the folder above' ? dirname(p.shares) : p.shares;
        const elsewhere = (): Record<string, string> => Object.fromEntries(Object.entries(p.state()).filter(([n]) => !n.startsWith('handout')));
        const [state, aside] = [elsewhere(), p.state()];
        const r = await p.run({ acts: [{ at, act: { kind: 'swap', path, to: folder(p) } }] });
        assert.ok(r.points.some((x) => x.name === at), `${at} was reached`);
        assert.notEqual(r.code, 0, 'stopped');
        assert.ok(!r.points.some((x) => x.name === 'place-shares' || x.name === 'place-done'), 'no key share was written');
        assert.ok(!r.steps.some((s) => /^(?:createSync|writeFileSync)$/u.test(s.name) && /-share-\d+-of-\d+\.json$/u.test(s.path)), 'nor begun');
        assert.deepEqual(elsewhere(), state, 'nothing is left, and the original is as before');
        // What the other program did stays, and nothing else is in there.
        const now = Object.entries(p.state()).filter(([n]) => n.startsWith('handout'));
        const top = kind === 'the folder above' ? 'handout' : 'handout/shares';
        const left = [...(top === 'handout' ? [] : ['handout']), top, ...(kind === 'not there before' ? [] : [`${top}-aside`]), ...(kind === 'the folder above' ? ['handout-aside/shares'] : [])];
        assert.deepEqual(now.map(([n]) => n).sort(), left.sort());
        if (kind === 'there before') assert.equal(p.state()['handout/shares-aside'], aside['handout/shares'], 'the folder moved aside has its rights');
        for (const words of SAYS.en) assert.match(p.words(r.err), words);
      });
    });

    it(`makes "case ${command}" stop and take everything back, too, if that happens while the folder is made`, LIMIT, async () => {
      const into: Way[] = [['the target', (p) => p.target], ...(command === 'init' ? [] : [['the original', (p: Place) => p.original] as const])];
      // The folder itself, or the one above it before the folder is made in it.
      const all = into.flatMap((way) => (['before', 'after'] as const).flatMap((when) => ['handout', 'handout/shares'].map((top) => ({ way, when, top }))));
      await each(all, ({ way: [what], when, top }) => `${what}, ${when} ${top} is made`, async ({ way: [, folder], when, top }) => {
        const p = await place(command);
        const elsewhere = (): Record<string, string> => Object.fromEntries(Object.entries(p.state()).filter(([n]) => !n.startsWith('handout')));
        const state = elsewhere();
        const path = join(p.folder, ...top.split('/'));
        const r = await p.run({ during: [{ when, step: 'mkdir', path: top === 'handout' ? 'handout$' : 'handout.shares$', act: { kind: 'swap', path, to: folder(p) } }] });
        assert.ok(lstatSync(path).isSymbolicLink(), 'the link was put there and stays');
        assert.notEqual(r.code, 0, 'stopped');
        assert.ok(!r.steps.some((s) => /^(?:createSync|writeFileSync)$/u.test(s.name) && /-share-\d+-of-\d+\.json$/u.test(s.path)), 'no key share was begun');
        assert.deepEqual(elsewhere(), state, 'nothing is left, and the original is as before');
        const now = Object.keys(p.state()).filter((n) => n.startsWith('handout'));
        assert.deepEqual(now.sort(), [...new Set(['handout', top, ...(when === 'after' ? [`${top}-aside`] : [])])].sort(), 'only what the other program did');
        for (const words of SAYS.en) assert.match(p.words(r.err), words);
      });
    });
  }
});

describe('key shares outside the case', () => {
  for (const command of COMMANDS) {
    it(`are written by "case ${command}", also beside or above it and with a similar name`, LIMIT, async () => {
      const beside = join('cases', 'deep');
      const allowed: Array<readonly [what: string, where: Where, folder?: (p: Place) => string]> = [
        ['the folder the case lies in, not there yet', { shares: beside }],
        ['the folder the case lies in, there', { shares: beside }, (p) => withParent(p)],
        ['a folder further up', { shares: 'cases' }],
        ['the folder with everything in it', { shares: '.' }],
        ['a folder beside the case', { shares: join(beside, 'shares') }],
        ['a link to the folder the case lies in', { shares: beside }, (p) => link(p, withParent(p))],
        ['a folder beside the case, by a link to the folder above both', { shares: join(beside, 'shares') }, (p) => join(link(p, withParent(p)), 'shares')],
        ['a longer name', { target: 'akte', shares: 'akte-teile' }],
        ['a longer name, both there', { target: 'akte', shares: 'akte-teile' }, (p) => {
          mkdirSync(p.shares);
          withTarget(p);
          return p.shares;
        }],
        ['a shorter name', { target: 'akte-teile', shares: 'akte' }],
        ...(command === 'init' ? [] : [['a name like the original', { shares: 'original-shares' }] as const]),
      ];
      await each(allowed, ([what]) => what, async ([what, where, folder]) => {
        const p = await place(command, where);
        const r = await p.run({ protect: sharesTo(folder?.(p) ?? p.shares) });
        assert.equal(r.code, 0, r.err);
        await p.finished(what);
      });
    });

    it(`are written by "case ${command}" into a folder with a name much like the case's once it is there, as the message advises`, LIMIT, async (t) => {
      // The letter without a dot has the same upper case as the one with it.
      const pairs = [['Sicherung', 'Sıcherung'], ['aktei', 'akteı'], ['akte²', 'akte2'], ['akte', 'ａｋｔｅ'], ['№ 1', 'No 1'], ['akte', 'AKTE'], ['Straße', 'STRASSE']] as const;
      const probe = await place(command);
      const apart = pairs.filter(([one, other]) => !sameName(probe, one, other));
      if (apart.length === 0) return t.skip('this file system takes each two of these names for one');
      await each(apart, ([is, asked]) => `${asked} for ${is}`, async ([is, asked]) => {
        const p = await place(command, { target: join('cases', is), shares: join('cases', asked) });
        const state = p.state();
        // Not there yet, the two may count as one; then the message must help.
        const first = await p.run();
        if (first.code === 0) return p.finished('at once');
        refused(first, p, state);
        assert.match(first.err, ADVICE.en);
        mkdirSync(p.shares, { recursive: true });
        const again = await p.run();
        assert.equal(again.code, 0, again.err);
        await p.finished('after the advice');
      });
    });
  }
});
