/**
 * What: Tests that a link someone else puts in the place of a folder the run
 *   made stays when the run is taken back, with everything above it and all
 *   it leads to: for the folder of the key shares, the target, the folders
 *   above both and a folder in the case; after a failure and after a stop
 *   signal; for every command that puts a case in place.
 * Why: On Windows removing a folder also removes a link to a folder. A run
 *   that only names the path would delete an entry that is not its own.
 * Security/quality: The way Windows removes folders is copied on every system
 *   (see removingLinks), so none of this depends on where the tests run. The
 *   link comes at a known file step, never after a wait, and each test shows
 *   that it came. What must go without a link is tested the same way.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { existsSync, lstatSync, mkdirSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { addToCase, initCase } from '../src/case.ts';
import { NODE_MOVE_FS } from '../src/ocflcase.ts';
import { removingLinks } from './support/drives.ts';
import { type Bases, COMMANDS, each, type Extra, makeBases, NO_SIGNALS, opening, Place, removeBases, stateOf } from './support/place.ts';
import type { Act, Report, Step } from './support/placerun.ts';

/** Longest time for one test; each normally takes well under half a minute. */
const LIMIT = { timeout: 300_000 } as const;
/** Every command that claims a target and gives it back. */
const ALL = [...COMMANDS, 'open', 'migrate'] as const;
type Name = (typeof ALL)[number];
/** The two ways in which a run ends early; a stop takes back by synchronous steps, a failure partly by others. */
const ENDS = [
  { how: 'fails', skip: false, drop: 'rm', unlink: 'unlink' },
  { how: 'is stopped', skip: NO_SIGNALS, drop: 'rmSync', unlink: 'unlinkSync' },
] as const;
type End = (typeof ENDS)[number];

let bases: Bases;
/** A case in the older folder layout, as "case migrate" takes it. */
let older = '';
/** The step of "case migrate" that removes the working folder: everything is placed, and the marker is still there. */
let migrateEnd = 0;

before(async () => {
  bases = await makeBases();
  older = join(dirname(bases.plain), 'older');
  await initCase(older, {});
  await addToCase(older, bases.capture);
  const p = await make('migrate');
  const r = await p.other(args(p, 'migrate'));
  assert.equal(r.code, 0, r.err);
  migrateEnd = r.steps.find((s) => s.name === 'rm' && /\.ptp-move-[0-9a-f-]+$/u.test(s.path))?.n ?? assert.fail('the working folder is removed');
}, LIMIT);
after(() => removeBases());

/** A folder for one run of a command, with a fresh copy of its original (test helper). */
async function make(name: Name): Promise<Place> {
  if (name === 'init' || name === 'encrypt' || name === 'rekey') return Place.make(name, name === 'rekey' ? bases.locked : bases.plain);
  return Place.make('rekey', name === 'open' ? bases.locked : older);
}

/** What the user types for the two commands that Place does not know (test helper). */
const args = (p: Place, name: 'open' | 'migrate'): string[] => ['case', name, p.original, p.target, ...(name === 'open' ? opening : [])];

/**
 * What: Runs a command that ends early, on a system where removing a folder
 *   also removes a link to one; gives what it said (test helper).
 * Why: Each command has another last moment before its case is in place;
 *   "case open" is ended while it only holds its claim, as afterwards it goes
 *   the way of "case migrate".
 * Security/quality: Shows that the run ended the way it was meant to.
 */
async function endEarly(p: Place, name: Name, end: End, extra: Extra): Promise<string> {
  const events = { removesLinks: true, ...extra };
  if (end.how === 'fails') {
    // A test that has a failure of its own needs no other one.
    const at: Extra = extra.fails !== undefined ? {} : name === 'migrate' ? { failStep: migrateEnd } : { failPoint: name === 'open' ? 'open-recording' : 'place-ready' };
    const r: Report = await (name === 'open' || name === 'migrate' ? p.other(args(p, name), { ...at, ...events }) : p.run({ ...at, ...events }));
    assert.notEqual(r.code, 0, 'the run failed');
    if (at.failPoint !== undefined) assert.ok(r.points.some((x) => x.name === at.failPoint), `${at.failPoint} was reached: ${r.err}`);
    return r.err;
  }
  const at: Extra = name === 'migrate' ? { holdStep: migrateEnd } : { holdPoint: name === 'open' ? 'open-recording' : 'place-ready' };
  const r = await (name === 'open' || name === 'migrate' ? p.stopOther(args(p, name), { ...at, ...events }) : p.stop({ ...at, ...events }));
  assert.deepEqual([r.code, r.signal], [130, null], r.err);
  return r.err;
}

/** The end of a path as a pattern, whatever separates its folders (test helper). */
const ending = (...names: string[]): string => `[\\\\/]${names.map((n) => n.replace(/[\\^$.*+?()[\]{}|/]/gu, '\\$&')).join('[\\\\/]')}$`;

/** A folder of someone else with a file and a folder in it; private, so the run has no reason to change its rights (test helper). */
function elsewhere(p: Place): string {
  const path = join(p.folder, 'elsewhere');
  mkdirSync(join(path, 'inner'), { recursive: true, mode: 0o700 });
  writeFileSync(join(path, 'mine.txt'), 'mine');
  return path;
}

/** Where the folder goes that a link takes the place of (test helper). */
const went = (p: Place): string => join(p.folder, 'went');

/** One moment at which a link comes: in the place of which folder, where it leads, and at which step (test helper). */
interface Swap {
  readonly what: string;
  readonly path: (p: Place) => string;
  /** The link leads to where the folder went, as when someone moves a folder and leaves a link behind. */
  readonly follows?: true;
  readonly step: (end: End) => string;
  readonly at: string;
  /** What else happens in that run. */
  readonly fails?: Extra['fails'];
}

/**
 * What: Runs a command for each moment and shows that the link is still
 *   there, that all it leads to is as before, that the folders above it are
 *   there, and that everything else of the run is gone (test helper).
 * Why: "Taken back" and "left alone" must hold together: a run that removed
 *   nothing at all would keep the link, too.
 * Security/quality: The whole folder of the run is compared, by name, rights
 *   and content.
 */
async function linkStays(name: Name, end: End, swaps: readonly Swap[]): Promise<void> {
  await each(swaps, (s) => s.what, async (s) => {
    const p = await make(name);
    const other = elsewhere(p);
    const state = p.state();
    const path = s.path(p);
    const to = s.follows === true ? went(p) : other;
    const act: Act = { kind: 'swap', path, to, aside: went(p) };
    const err = await endEarly(p, name, end, { during: [{ when: 'after', step: s.step(end), path: s.at, act }], ...(s.fails === undefined ? {} : { fails: s.fails }) });
    assert.ok(existsSync(went(p)), `the link was put there: ${err}`);
    assert.equal(lstatSync(path, { throwIfNoEntry: false })?.isSymbolicLink(), true, `the link is still there: ${err}`);
    assert.equal(realpathSync(path), realpathSync(to), 'and leads where it did');
    const now = p.state();
    for (const [n, was] of Object.entries(state)) assert.equal(now[n], was, `${n} is as before`);
    // New are only the link, the folders above it and the one moved away.
    const above: string[] = [];
    for (let dir = path; dir !== p.folder; dir = dirname(dir)) above.push(relative(p.folder, dir).split(sep).join('/'));
    assert.deepEqual(Object.keys(now).filter((n) => state[n] === undefined).sort(), [...above, 'went'].sort(), 'nothing else is left, and nothing above the link is gone');
  });
}

const target = (p: Place): string => p.target;
const aboveTarget = (p: Place): string => dirname(p.target);
const shares = (p: Place): string => p.shares;
const drop = (end: End): string => end.drop;
const always = (step: string) => (): string => step;

/** The moments for the target, which lies in two folders the run makes, too ("cases/deep/new"). */
const AT_TARGET: readonly Swap[] = [
  { what: 'the target, once its marker is gone', path: target, step: drop, at: ending('new', '.incomplete') },
  { what: 'the target, moved away right after it was claimed', path: target, follows: true, step: always('writeFile'), at: ending('new', '.incomplete') },
  { what: 'the folder above, once the target is gone', path: aboveTarget, step: always('rmdirSync'), at: ending('deep', 'new') },
  { what: 'the first folder made, once those below are gone', path: (p) => dirname(aboveTarget(p)), step: always('rmdirSync'), at: ending('cases', 'deep') },
];

/** The moments for a claim that fails before the target is this run's. */
const WHILE_CLAIMING: readonly Swap[] = [
  { what: 'the folder above, and the target cannot be made', path: aboveTarget, step: always('mkdir'), at: ending('cases', 'deep'), fails: [{ step: '^mkdir$', path: ending('deep', 'new') }] },
  { what: 'the target, and its marker cannot be made', path: target, step: always('mkdir'), at: ending('deep', 'new'), fails: [{ step: '^writeFile$', path: ending('new', '.incomplete') }] },
];

/** The moments for the folder of the key shares, which lies in one the run makes, too ("handout/shares"). */
const AT_SHARES: readonly Swap[] = [
  { what: 'the folder, right after it was made', path: shares, step: always('mkdir'), at: ending('handout', 'shares') },
  { what: 'the folder, moved away with the key shares in it', path: shares, follows: true, step: always('rename'), at: ending('signatures') },
  { what: 'the folder above, once the folder is gone', path: (p) => dirname(p.shares), step: always('rmdirSync'), at: ending('handout', 'shares') },
];

describe('removing a folder as on Windows', () => {
  it('removes a link to a folder but not what it leads to, and is as usual for all else', async () => {
    const root = join(dirname(bases.plain), 'steps');
    const [real, full, link] = ['real', 'full', 'link'].map((n) => join(root, n)) as [string, string, string];
    const fs = removingLinks(NODE_MOVE_FS);
    const both = [(path: string) => fs.rmdir(path), async (path: string) => fs.rmdirSync(path)];
    for (const remove of both) {
      mkdirSync(real, { recursive: true });
      mkdirSync(full);
      writeFileSync(join(full, 'mine.txt'), 'mine');
      symlinkSync(full, link, 'junction');
      const inside = stateOf(full);
      await remove(link);
      assert.equal(lstatSync(link, { throwIfNoEntry: false }), undefined, 'the link is gone');
      assert.deepEqual(stateOf(full), inside, 'what it led to is as before');
      await assert.rejects(remove(full), 'a folder with something in it stays');
      await assert.rejects(remove(join(full, 'mine.txt')), 'a file is no folder');
      await assert.rejects(remove(link), 'nothing is there');
      await remove(real);
      assert.deepEqual(readdirSync(root), ['full'], 'an empty folder goes');
      rmSync(root, { recursive: true });
    }
  });
});

describe('a link that someone else puts in the place of a folder the run made', () => {
  for (const end of ENDS) {
    const limit = { ...LIMIT, skip: end.skip };
    for (const name of ALL) {
      it(`stays when "case ${name}" ${end.how}: the target or a folder above it`, limit, () => linkStays(name, end, AT_TARGET));
    }
    for (const name of COMMANDS) {
      it(`stays when "case ${name}" ${end.how}: the folder of the key shares or the one above it`, limit, () => linkStays(name, end, AT_SHARES));
    }
  }

  for (const name of ALL) {
    it(`stays when "case ${name}" cannot claim its target`, LIMIT, () => linkStays(name, ENDS[0], WHILE_CLAIMING));
  }

  it('stays when it leads into the new case and the run stops because of that', LIMIT, async () => {
    await each(COMMANDS, (name) => name, async (name) => {
      const p = await make(name);
      const state = p.state();
      const act: Act = { kind: 'swap', path: p.shares, to: p.target, aside: went(p) };
      const r = await p.run({ removesLinks: true, during: [{ when: 'after', step: 'mkdir', path: ending('handout', 'shares'), act }] });
      assert.notEqual(r.code, 0, 'stopped');
      assert.equal(lstatSync(p.shares, { throwIfNoEntry: false })?.isSymbolicLink(), true, `the link is still there: ${r.err}`);
      assert.deepEqual(Object.keys(p.state()).filter((n) => state[n] === undefined).sort(), ['handout', 'handout/shares', 'went'], 'the case is gone, and only what the other program did is left');
    });
  });
});

describe('a link that someone else puts in the place of a folder in the case', () => {
  /**
   * What: The folders in a case that hold a single file, by full path, as a
   *   run that failed removed them (test helper).
   * Why: Once that file is gone the folder is next, so a link that comes then
   *   comes between the look at the folder and its removal, in whatever order
   *   a file system lists the others.
   * Security/quality: Taken from what the run did, not from a list here.
   */
  async function singles(name: Name): Promise<string[]> {
    const p = await make(name);
    const at: Extra = name === 'migrate' ? { failStep: migrateEnd } : { failPoint: 'place-ready' };
    const r = await (name === 'migrate' ? p.other(args(p, name), at) : p.run(at));
    const inCase = (s: Step): boolean => s.path.startsWith(`${p.target}${sep}`) && !s.path.includes('.ptp-move-');
    const gone = r.steps.filter((s) => inCase(s) && (s.name === 'unlink' || s.name === 'rmdir'));
    return gone.filter((s) => s.name === 'rmdir').flatMap((s) => {
      const [only, ...more] = gone.filter((x) => dirname(x.path) === s.path);
      return only === undefined || more.length > 0 || only.name !== 'unlink' ? [] : [s.path];
    });
  }

  for (const end of ENDS) {
    for (const name of [...COMMANDS, 'migrate'] as const) {
      it(`stays when "case ${name}" ${end.how}, and the case stays marked`, { ...LIMIT, skip: end.skip }, async () => {
        // A moved case keeps its log deep in folders with names made anew in
        // each run; an encrypted one always has one recipient.
        const last = name === 'migrate' ? ['v1', 'content', 'log'] : ['new', 'recipients'];
        const found = (await singles(name)).filter((folder) => new RegExp(ending(...last), 'u').test(folder));
        assert.equal(found.length, 1, 'one such folder, with one file');
        const p = await make(name);
        const other = elsewhere(p);
        const inside = stateOf(other);
        const at = `${ending(...last).slice(0, -1)}[\\\\/][^\\\\/]+$`;
        const err = await endEarly(p, name, end, { during: [{ when: 'after', step: end.unlink, path: at, act: { kind: 'swap-around', to: other, aside: went(p) } }] });
        assert.ok(existsSync(went(p)), `the link was put there: ${err}`);
        assert.ok(existsSync(p.target), `the target is still there, as the link in it is not the run's: ${err}`);
        const links = Object.entries(stateOf(p.target)).filter(([, is]) => is.startsWith('link ')).map(([n]) => n);
        assert.equal(links.length, 1, `the link is still there: ${err}`);
        const path = join(p.target, links[0] as string);
        assert.match(path, new RegExp(ending(...last), 'u'), 'in the place of the folder');
        assert.equal(realpathSync(path), realpathSync(other), 'and leads where it did');
        assert.deepEqual(stateOf(other), inside, 'all it leads to is as before');
        assert.ok(existsSync(join(p.target, '.incomplete')), 'the case counts as unfinished');
        assert.ok(err.includes(p.target), `the target is named: ${err}`);
        assert.deepEqual(p.shareFiles(), [], 'no key share is left');
      });
    }
  }
});

describe('without such a link', () => {
  for (const end of ENDS) {
    it(`everything goes as before when a run ${end.how}`, { ...LIMIT, skip: end.skip }, async () => {
      await each(ALL, (name) => name, async (name) => {
        const p = await make(name);
        const state = p.state();
        await endEarly(p, name, end, {});
        p.unchanged(state, 'everything is as before');
      });
    });
  }
});
