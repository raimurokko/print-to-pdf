/**
 * What: Tests how "case init", "case encrypt" and "case rekey" put a new
 *   encrypted case in place when nothing stops the process: what is checked
 *   before any plain text is made, the order of the steps, that a failure at
 *   any step takes everything back, what stays because it is someone else's,
 *   and when "case rekey" refuses because the original changed.
 * Why: A new case that is only half there, or key shares left over from a
 *   run that failed, can lock the owner out or let others in; and lines that
 *   came into the original meanwhile must never be missing unnoticed.
 * Security/quality: Every test compares the whole folder of its run before
 *   and after. The number of steps is counted in a clean run first and
 *   checked, so no loop passes because it had nothing to do.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { cpSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { generateHybridIdentity, identityToRecipient } from 'age-encryption';
import { checkSeal } from '../src/casecrypt.ts';
import { cliMessages } from '../src/messages.ts';
import { type Bases, type Command, COMMANDS, each, type Extra, lastStep, makeBases, NO_LOCKING, opening, Place, putHalf, putNewer, removeBases, sealLines, SHARE_COUNT, stateOf } from './support/place.ts';
import { type Act, type Report, rights } from './support/placerun.ts';

/** Longest time for one test; each normally takes well under half a minute. */
const LIMIT = { timeout: 300_000 } as const;
/** Size of a public key of mceliece6960119; a key of any other size is refused for its size alone. */
const MCE_PUBLIC_BYTES = 1_047_319;
const LOCK_CHILD = join(import.meta.dirname, 'support', 'lock-child.ts');
/** The points of placing, in order; the ones on the original only for "case rekey". */
const ORDER: Readonly<Record<Command, readonly string[]>> = {
  init: ['place-claimed', 'place-built', 'place-shares', 'place-ready', 'place-done'],
  encrypt: ['place-claimed', 'place-built', 'place-shares', 'place-ready', 'place-done'],
  rekey: ['place-claimed', 'place-built', 'place-locked', 'place-compared', 'place-shares', 'place-ready', 'place-done', 'place-noted'],
};
const WORK = /^\.ptp-move-[0-9a-f-]{36}$/u;

let bases: Bases;
before(async () => {
  bases = await makeBases();
}, LIMIT);
after(() => removeBases());

/** A folder for one run of a command, with a fresh copy of its original (test helper). */
const place = (command: Command, from = command === 'rekey' ? bases.locked : bases.plain): Promise<Place> => Place.make(command, from);

/** One run of each command that nothing disturbs, made on first use. */
const clean = new Map<Command, Promise<{ place: Place; report: Report; before: Record<string, string> }>>();
function cleanRun(command: Command): Promise<{ place: Place; report: Report; before: Record<string, string> }> {
  const known = clean.get(command);
  if (known !== undefined) return known;
  const made = (async () => {
    const p = await place(command);
    const state = p.state();
    const report = await p.run();
    assert.equal(report.code, 0, report.err);
    return { place: p, report, before: state };
  })();
  clean.set(command, made);
  return made;
}

/** The entries of one part of a folder's state, by the start of their name (test helper). */
const part = (state: Record<string, string>, start: string): Record<string, string> => Object.fromEntries(Object.entries(state).filter(([n]) => n === start || n.startsWith(`${start}/`)));

/** The files in a folder's state, without its folders and their rights (test helper). */
const filesOnly = (state: Record<string, string>): Record<string, string> => Object.fromEntries(Object.entries(state).filter(([, v]) => !v.startsWith('folder')).map(([n, v]) => [n, v.replace(/^file \d+ /u, '')]));

/** Shows that a run was refused, in words that fit, and that what it was given is as before (test helper). */
function refused(r: Report, p: Place, state: Record<string, string>, says: RegExp | undefined, why: string): void {
  assert.notEqual(r.code, 0, `${why}: refused`);
  p.unchanged(state, why);
  if (says !== undefined) assert.match(r.err, says, why);
}

describe('what is checked before any plain text is made', () => {
  for (const command of COMMANDS) {
    it(`stops "case ${command}" with nothing made at all`, LIMIT, async () => {
      const pass = command === 'rekey' ? '--new-passphrase' : '--passphrase';
      const pq = await identityToRecipient(await generateHybridIdentity());
      const mce = randomBytes(MCE_PUBLIC_BYTES).toString('base64');
      const file = (more: Record<string, string>): string => JSON.stringify({ schema: 'print-to-pdf/case-recipient', schemaVersion: 1, ...more });
      const FILES = { 'mce.pub': file({ kind: 'mce', mce }), 'both.pub': file({ kind: 'pq+mce', pq, mce }), 'pq.pub': file({ kind: 'pq', pq }), 'cut.pub': '{"schema":', 'other.pub': '{"schema":"something-else"}', 'empty.pub': 'no recipient in here\n' };
      const holders = (name: string): string[] => ['--shares', '2', '--holder', 'pq.pub', '--holder', name];
      const cases: Array<[what: string, says: RegExp | undefined, protect: string[], prepare?: (p: Place) => void]> = [
        ['a McEliece recipient without the program', /mceliece/iu, ['--recipient', 'mce.pub']],
        ['a recipient of both kinds without the program', /mceliece/iu, ['--recipient', 'both.pub']],
        ['the same next to a passphrase', /mceliece/iu, ['--recipient', 'both.pub', pass, 'env:NP']],
        ['a McEliece holder without the program', /mceliece/iu, holders('mce.pub')],
        ['a holder of both kinds without the program', /mceliece/iu, holders('both.pub')],
        ['a recipient file that is not there', /gone\.pub/u, ['--recipient', 'gone.pub']],
        ['a recipient file that is cut short', undefined, ['--recipient', 'cut.pub']],
        ['a recipient file of another kind', undefined, ['--recipient', 'other.pub']],
        ['a recipient file without a recipient', undefined, ['--recipient', 'empty.pub']],
        ['a holder file that is not there', /gone\.pub/u, holders('gone.pub')],
        ['a holder file that is cut short', undefined, holders('cut.pub')],
        ['a passphrase that is too short', /too short/u, [pass, 'env:SHORT']],
        ['a passphrase that is not set', /NOWHERE/u, [pass, 'env:NOWHERE']],
        ['a target with a file in it', /new/u, [pass, 'env:NP'], (p) => {
          mkdirSync(p.target, { recursive: true });
          writeFileSync(join(p.target, 'mine.txt'), 'mine');
        }],
        ['a target that is a file', /new/u, [pass, 'env:NP'], (p) => {
          mkdirSync(dirname(p.target), { recursive: true });
          writeFileSync(p.target, 'mine');
        }],
      ];
      await each(cases, ([what]) => what, async ([what, says, protect, prepare]) => {
        const p = await place(command);
        for (const [name, text] of Object.entries(FILES)) writeFileSync(join(p.folder, name), text);
        mkdirSync(join(p.folder, 'no-programs'));
        prepare?.(p);
        const state = p.state();
        const r = await p.run({ protect: protect.map((a) => (a.endsWith('.pub') ? join(p.folder, a) : a)), env: { PRINT_TO_PDF_MCELIECE_DIR: join(p.folder, 'no-programs') } });
        refused(r, p, state, says, what);
        assert.deepEqual(r.temporary.filter((n) => n.startsWith('ptp-')), [], `${what}: no folder for plain text was ever made`);
        assert.deepEqual(r.points.map((x) => x.name), [], `${what}: no step was begun`);
      });
    });
  }
});

describe('the order in which a case is placed', () => {
  for (const command of COMMANDS) {
    it(`is kept by "case ${command}", with nothing readable in the target at any time`, LIMIT, async () => {
      const { place: p, report: r, before: state } = await cleanRun(command);
      const points = r.points.filter((x) => x.name.startsWith('place-'));
      assert.deepEqual(points.map((x) => x.name), ORDER[command]);
      const at = (name: string): (typeof points)[number] => points.find((x) => x.name === name) as (typeof points)[number];
      const shown = (name: string): string[] => at(name).look.entries.filter((n) => !WORK.test(n));
      const final = readdirSync(p.target).sort();
      assert.ok(final.includes('case.json') && final.includes('seal.jsonl'), final.join(', '));

      // Marked first; the whole case is made and checked in the working folder.
      assert.equal(at('place-claimed').look.marker, true);
      assert.deepEqual([shown('place-claimed'), at('place-claimed').look.shares], [[], []]);
      assert.equal(at('place-built').built, true, 'the new case is finished and passes its check');
      assert.equal(at('place-built').look.entries.filter((n) => WORK.test(n)).length, 1, 'in one working folder in the target');
      assert.deepEqual([shown('place-built'), at('place-built').look.shares], [[], []]);
      // Then the key shares, then the entries, and the marker goes last.
      assert.deepEqual([shown('place-shares'), at('place-shares').look.shares.length], [[], SHARE_COUNT]);
      assert.deepEqual(at('place-ready').look.entries, final, 'every entry is in place and the working folder is gone');
      for (const { name, look } of points) assert.equal(look.marker, !['place-done', 'place-noted'].includes(name), `the marker at ${name}`);
      for (const { name, leaks } of r.points) assert.deepEqual(leaks, [], `nothing readable in the target at ${name}`);

      // A case only the key shares open is never there without all of them.
      const looks = [...r.steps.map((s) => ({ where: `step ${s.n} ${s.name}`, look: s.look })), ...r.points.map((x) => ({ where: x.name, look: x.look }))];
      for (const { where, look } of looks) if (!look.marker && look.entries.some((n) => !WORK.test(n))) assert.equal(look.shares.length, SHARE_COUNT, `${where}: a case without its marker has every key share`);

      // Each key share is made empty and new first and then filled, never by way of the target.
      const writes = r.steps.filter((s) => (s.name === 'createSync' || s.name === 'fillSync') && dirname(s.path) === p.shares);
      assert.deepEqual(writes.map((s) => [basename(s.path), s.name]).sort(), p.shareFiles().flatMap((n) => [[n, 'createSync'], [n, 'fillSync']]));
      for (const n of p.shareFiles()) assert.ok(writes.findIndex((s) => basename(s.path) === n && s.name === 'createSync') < writes.findIndex((s) => basename(s.path) === n && s.name === 'fillSync'), n);
      assert.ok(r.steps.some((s) => s.name === 'mkdir' && s.path === p.shares), 'their folder is made by a step of its own');
      if (process.platform !== 'win32') {
        for (const n of p.shareFiles()) assert.match(stateOf(p.shares)[n] as string, /^file 600 /u, n);
        assert.match(stateOf(p.shares)['.'] as string, /^folder 700$/u);
      }

      await p.finished(command);
      await p.finished(`${command}, other key shares`, [2, 3]);
      if (command === 'init') return;
      if (command === 'encrypt') {
        assert.deepEqual(part(p.state(), 'original'), part(state, 'original'), 'the original is as before');
        return;
      }
      // The original is locked only once the new case is finished, by one lock up to the note.
      for (const name of ['place-claimed', 'place-built']) assert.equal(at(name).look.lock, undefined, `no lock at ${name}`);
      const lock = at('place-locked').look.lock;
      assert.ok(lock !== undefined && lock !== '', 'locked');
      for (const name of ['place-compared', 'place-shares', 'place-ready', 'place-done']) assert.equal(at(name).look.lock, lock, `the same lock at ${name}`);
      const seal = readFileSync(join(bases.locked, 'seal.jsonl'), 'utf8');
      for (const { name, seal: now } of points) assert.equal(now === seal, name !== 'place-noted', `the seal of the original at ${name}`);
      // The note adds two lines and new files; nothing that was there changes.
      assert.equal(sealLines(p.original), sealLines(bases.locked) + 2);
      assert.ok(readFileSync(join(p.original, 'seal.jsonl'), 'utf8').startsWith(seal));
      const now = part(p.state(), 'original');
      for (const [n, v] of Object.entries(part(state, 'original'))) if (n !== 'original/seal.jsonl') assert.equal(now[n], v, n);
      assert.equal((await checkSeal(p.original)).ok, true);
    });
  }
});

describe('a step that fails', () => {
  for (const command of COMMANDS) {
    it(`takes back everything "case ${command}" did, whichever step it is, and the next try works`, LIMIT, async () => {
      const { place: done, report } = await cleanRun(command);
      const last = lastStep(report, done);
      // Each entry of the case, the marker, the working folder with its own
      // marker and its removal, two per key share and the removal of the marker.
      const least = readdirSync(done.target).length + 2 * SHARE_COUNT + 5;
      assert.ok(last >= least, `${last} steps, at least ${least} expected`);
      let retry: Place | undefined;
      await each(report.steps.slice(0, last), (s) => `step ${s.n} (${s.name} ${done.words(s.path)})`, async (s) => {
        const p = await place(command);
        const state = p.state();
        const r = await p.run({ failStep: s.n });
        assert.ok(r.steps.length >= s.n, 'the step was reached');
        refused(r, p, state, undefined, 'everything is as before');
        assert.match(p.words(r.err), /^The encrypted case could not be put in place .*ENOSPC.*Everything from this run was taken back, key shares too\.$/mu);
        if (s.n === last) retry = p;
      });
      const again = await (retry as Place).run();
      assert.equal(again.code, 0, again.err);
      await (retry as Place).finished('the next try');
    });

    it(`is told in German, and in the JSON output, too, when "case ${command}" fails`, LIMIT, async () => {
      const { place: done, report } = await cleanRun(command);
      await each([['de', false], ['de', true], ['en', true]] as const, (x) => x.join(' '), async ([lang, json]) => {
        const p = await place(command);
        const r = await p.run({ lang, json, failStep: lastStep(report, done) });
        assert.notEqual(r.code, 0);
        const said = json ? jsonError(r) : r.err;
        assert.ok(said.includes(cliMessages(lang).encryptNotPlaced(`${join(p.target, '.incomplete')} (ENOSPC)`)), said);
      });
    });

    it(`takes it back at every point of "case ${command}" up to the end of placing, too`, LIMIT, async () => {
      const { report } = await cleanRun(command);
      const names = report.points.map((x) => x.name);
      const until = names.slice(0, names.indexOf('place-done'));
      for (const name of ORDER[command].slice(0, ORDER[command].indexOf('place-done'))) assert.ok(until.includes(name), `${name} was reached`);
      await each(until, (name) => name, async (name) => {
        const p = await place(command);
        const state = p.state();
        const r = await p.run({ failPoint: name });
        assert.equal(r.points.at(-1)?.name, name, 'nothing goes on after it');
        refused(r, p, state, undefined, 'everything is as before');
      });
    });

    it(`leaves no part of a key share when "case ${command}" stops in the middle of writing one`, LIMIT, async () => {
      await each([1, SHARE_COUNT], (n) => `key share ${n}`, async (cutShare) => {
        const p = await place(command);
        const state = p.state();
        const r = await p.run({ cutShare });
        assert.equal(r.steps.filter((s) => s.name === 'fillSync').length, cutShare, 'cut at that key share');
        refused(r, p, state, undefined, 'everything is as before');
      });
    });
  }
});

describe('a new case that is not right', () => {
  for (const command of COMMANDS) {
    /** Runs with a planned fault and expects that the run notices and leaves nothing (test helper). */
    const noticed = async (fault: Extra, last: string): Promise<Report> => {
      const p = await place(command);
      const state = p.state();
      const r = await p.run(fault);
      refused(r, p, state, undefined, 'everything is as before');
      assert.ok(!r.points.some((x) => x.name === last), `${last} was not reached`);
      return r;
    };

    it(`is not put in place by "case ${command}" when its signature is wrong`, LIMIT, async () => {
      const r = await noticed({ badSignatures: true }, 'place-shares');
      assert.ok(r.points.some((x) => x.name === 'place-claimed'), 'it was the finished case that was refused');
    });

    it(`is not put in place by "case ${command}" when its key shares do not open it`, LIMIT, async () => {
      // Any two of them must open it, so each one counts.
      await each([1, 2, SHARE_COUNT], (n) => `key share ${n}`, async (badShare) => {
        await noticed({ badShare }, 'place-shares');
      });
    });

    it(`is not put in place by "case ${command}" when any one of many key shares does not open it`, LIMIT, async () => {
      // More than twice as many as are needed, so the first and the last ones are not all.
      const all = [[2, 5], [3, 8]].flatMap(([k, n]) => Array.from({ length: n as number }, (_, i) => [k, n, i + 1] as [number, number, number]));
      await each(all, ([k, n, share]) => `key share ${share} of ${n}, ${k} needed`, async ([k, n, badShare]) => {
        const p = await place(command);
        const state = p.state();
        const r = await p.run({ badShare, protect: ['--shares', String(k), '--plain-shares', String(n), '--shares-out', p.shares, '--variant', 'B'] });
        refused(r, p, state, undefined, 'everything is as before');
        assert.ok(!r.points.some((x) => x.name === 'place-shares'), 'no key share was written');
      });
    });

    it(`is not put in place by "case ${command}" when a key share is written only in part and nothing says so`, LIMIT, async () => {
      await each([1, SHARE_COUNT], (n) => `key share ${n}`, async (shortShare) => {
        const r = await noticed({ shortShare }, 'place-ready');
        assert.equal(r.steps.filter((s) => s.name === 'fillSync').length, shortShare, 'noticed at that key share');
      });
    });
  }
});

describe('what belongs to someone else', () => {
  /** A target and a folder for key shares that are there already, with files and rights of their own. */
  function furnish(p: Place): void {
    mkdirSync(join(p.target, '.git'), { recursive: true });
    mkdirSync(p.shares, { recursive: true, mode: 0o755 });
    for (const [path, text] of [[join(p.target, '.git', 'config'), '[core]'], [join(p.target, '.env'), 'A=1'], [join(p.target, '.DS_Store'), 'x'], [join(p.shares, 'notes.txt'), 'mine']] as const) writeFileSync(path, text);
    // Whatever the process's mask is, others may read this folder.
    if (process.platform !== 'win32') rights(p.shares, 0o755);
  }

  for (const command of COMMANDS) {
    it(`stays as it is when "case ${command}" fails, with its rights, and when it works`, LIMIT, async () => {
      await each(['place-built', 'place-shares', 'place-ready'], (name) => name, async (name) => {
        const p = await place(command);
        furnish(p);
        const state = p.state();
        const r = await p.run({ failPoint: name });
        assert.equal(r.points.at(-1)?.name, name);
        refused(r, p, state, undefined, 'everything is as before');
        if (name !== 'place-ready') return;
        const again = await p.run();
        assert.equal(again.code, 0, again.err);
        await p.finished('the next try');
        const now = filesOnly(p.state());
        for (const [n, v] of Object.entries(filesOnly(state))) if (!n.startsWith('original/')) assert.equal(now[n], v, n);
      });
    });

    it(`stays when it comes while "case ${command}" runs and the run then fails`, LIMIT, async () => {
      const p = await place(command);
      const state = p.state();
      const mine = [join(p.target, 'mine.txt'), join(p.shares, 'mine.txt')];
      const r = await p.run({ acts: mine.map((path) => ({ at: 'place-shares', act: { kind: 'write', path, text: 'mine' } as Act })), failPoint: 'place-ready' });
      assert.notEqual(r.code, 0);
      for (const path of mine) assert.equal(readFileSync(path, 'utf8'), 'mine');
      const now = filesOnly(p.state());
      // Whether the marker stays next to a stranger's file is left open here.
      delete now['cases/deep/new/.incomplete'];
      assert.deepEqual(now, { ...filesOnly(state), 'cases/deep/new/mine.txt': now['cases/deep/new/mine.txt'], 'handout/shares/mine.txt': now['handout/shares/mine.txt'] });
    });

    it(`is never replaced when it has a name "case ${command}" needs`, LIMIT, async () => {
      const taken: Array<[what: string, at: string, act: (p: Place, victim: string) => Act, left: RegExp]> = [
        ['an entry of the case', 'place-shares', (p) => ({ kind: 'write', path: join(p.target, 'seal.jsonl'), text: 'mine' }), /^cases\/deep\/new\/seal\.jsonl$/u],
        ['a key share', 'place-built', () => ({ kind: 'take-share', index: 2, text: 'mine' }), /^handout\/shares\/.*-share-2-of-3\.json$/u],
        ['a link in the place of a key share', 'place-built', (_p, victim) => ({ kind: 'take-share', index: 2, text: '', linkTo: victim }), /^handout\/shares\/.*-share-2-of-3\.json$/u],
      ];
      // Links need a special right on Windows.
      await each(process.platform === 'win32' ? taken.slice(0, 2) : taken, ([what]) => what, async ([what, at, act, left]) => {
        const p = await place(command);
        const victim = join(p.folder, 'victim.txt');
        writeFileSync(victim, 'not a key share');
        const state = filesOnly(p.state());
        const r = await p.run({ acts: [{ at, act: act(p, victim) }] });
        assert.ok(r.points.some((x) => x.name === at), `${at} was reached`);
        assert.notEqual(r.code, 0, what);
        const now = filesOnly(p.state());
        delete now['cases/deep/new/.incomplete'];
        const added = Object.keys(now).filter((n) => state[n] === undefined);
        assert.equal(added.length, 1, `only the other file is new: ${added.join(', ')}`);
        const name = added[0] as string;
        assert.match(name, left);
        assert.ok(r.err.includes(basename(name)), `the message names it: ${r.err}`);
        if (what.startsWith('a link')) assert.equal(now[name], `link ${victim}`);
        else assert.equal(readFileSync(join(p.folder, name), 'utf8'), 'mine');
        delete now[name];
        assert.deepEqual(now, state, 'everything else is as before');
      });
    });

    it(`stays when it takes the name of a key share just before "case ${command}" makes that file`, LIMIT, async () => {
      await each([1, SHARE_COUNT], (n) => `key share ${n}`, async (index) => {
        const p = await place(command);
        const state = p.state();
        const r = await p.run({ during: [{ when: 'before', step: 'createSync', path: `-share-${index}-of-`, act: { kind: 'take-share', index, text: 'mine' } }] });
        assert.notEqual(r.code, 0, 'refused');
        const [share, ...more] = p.shareFiles();
        assert.ok(share?.includes(`-share-${index}-of-`) === true && more.length === 0, `only the other file is there: ${p.shareFiles().join(', ')}`);
        assert.equal(readFileSync(join(p.shares, share), 'utf8'), 'mine');
        assert.ok(r.err.includes(share), `the message names it: ${r.err}`);
        // It is not the run's, so nothing of the run is in doubt: the target goes, with its marker.
        const now = filesOnly(p.state());
        delete now[`handout/shares/${share}`];
        assert.deepEqual(now, filesOnly(state), 'everything else is as before');
        assert.equal(existsSync(p.target), false, 'the target is gone');
      });
    });

    if (command === 'init') continue;
    it(`makes "case ${command}" take everything back when the name of a key share was taken from the start`, LIMIT, async () => {
      const p = await place(command);
      mkdirSync(p.shares, { recursive: true });
      const id = (JSON.parse(readFileSync(join(p.original, 'case.json'), 'utf8')) as { caseId: string }).caseId;
      writeFileSync(join(p.shares, `${id}-share-2-of-${SHARE_COUNT}.json`), 'mine');
      const state = p.state();
      refused(await p.run(), p, state, /-share-2-of-3\.json/u, 'a key share of an earlier run');
    });
  }

  it('stays, too, if it was a key share that someone changed; the user is told, and the target stays marked', LIMIT, async () => {
    const runs: Array<[Command, 'de' | 'en', boolean]> = [['init', 'en', false], ['encrypt', 'de', false], ['rekey', 'en', false], ['rekey', 'de', false], ['rekey', 'en', true]];
    await each(runs, ([command, lang, json]) => `${command} ${lang}${json ? ' as JSON' : ''}`, async ([command, lang, json]) => {
      const p = await place(command);
      const state = filesOnly(p.state());
      const r = await p.run({ lang, json, acts: [{ at: 'place-shares', act: { kind: 'change-share', index: 1, text: 'changed by someone else' } }], failPoint: 'place-ready' });
      assert.notEqual(r.code, 0);
      const [share, ...more] = p.shareFiles();
      assert.ok(share !== undefined && more.length === 0, `only the changed one stays: ${p.shareFiles().join(', ')}`);
      assert.ok(readFileSync(join(p.shares, share), 'utf8').endsWith('changed by someone else'));
      assert.deepEqual(readdirSync(p.target), ['.incomplete'], 'nothing but the marker');
      const now = filesOnly(p.state());
      delete now['cases/deep/new/.incomplete'];
      delete now[`handout/shares/${share}`];
      assert.deepEqual(now, state, 'everything else is as before');
      const text = json ? jsonError(r) : r.err;
      for (const word of [share, p.target, '.incomplete']) assert.ok(text.includes(word), `${word} is named: ${text}`);
      assert.match(p.words(text).replaceAll(share, '<file>'), lang === 'de' ? /Teilschlüssel/u : /key share/u);
    });
  });
});

/** The text of the event "error" in the JSON output (test helper). */
function jsonError(r: Report): string {
  const events = r.out.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as { event?: string; message?: string });
  const error = events.find((e) => e.event === 'error');
  assert.ok(error?.message !== undefined, r.out);
  return error.message;
}

/** The result of a run in the JSON output (test helper). */
function resultOf(r: Report): Record<string, unknown> {
  const made = r.out.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as Record<string, unknown>).find((e) => e['event'] === 'case');
  assert.ok(made !== undefined, r.out);
  return made;
}

/** What the user is told about the old case when something new is in it, in both languages. */
const KEEP_IT = { en: /Do not delete the old case/u, de: /Löschen Sie die alte Akte nicht/u } as const;

describe('a case that is in place', () => {
  it('stays, whatever fails afterwards', LIMIT, async () => {
    await each(COMMANDS, (c) => c, async (command) => {
      const p = await place(command);
      const state = p.state();
      const r = await p.run({ failPoint: 'place-done' });
      assert.ok(r.points.some((x) => x.name === 'place-done'), 'the point was reached');
      await p.finished(command);
      assert.deepEqual(part(p.state(), 'original'), part(state, 'original'), 'the original has no note and is as before');
    });
  });

  it('stays when only the answer to the last step is lost', LIMIT, async () => {
    await each(COMMANDS, (c) => c, async (command) => {
      const p = await place(command);
      const r = await p.run({ lostReply: true });
      lastStep(r, p);
      assert.equal(r.code, 0, r.err);
      await p.finished(command);
      if (command === 'rekey') assert.equal(sealLines(p.original), sealLines(bases.locked) + 2, 'with the note in the original');
    });
  });

  it('and has no note in the original is said to be so, with no wrong reason', LIMIT, async () => {
    // The note fails at its point, or because its signature cannot get its
    // name: a folder has it.
    const number = sealLines(bases.locked) + 2;
    await each((['en', 'de'] as const).flatMap((lang) => ['point', 'name'].map((how) => [lang, how] as const)), (x) => x.join(' '), async ([lang, how]) => {
      const p = await place('rekey');
      const foreign = join(p.original, 'signatures', `${number}.json`, 'mine.txt');
      const r = await p.run({ lang, ...(how === 'point' ? { failPoint: 'place-done' } : { acts: [{ at: 'place-done', act: { kind: 'write', path: foreign, text: 'mine' } }] }) });
      assert.ok(r.points.some((x) => x.name === 'place-done'), 'the point was reached');
      await p.finished(lang);
      assert.equal(sealLines(p.original), sealLines(bases.locked), 'no line was added');
      if (how === 'name') assert.equal(readFileSync(foreign, 'utf8'), 'mine', 'what was there stays');
      noteMissing(r.err, lang);
    });
  });
});

/** Shows that a text says that the original has no note, without blaming its age or a missing key (test helper). */
function noteMissing(text: string, lang: 'de' | 'en'): void {
  assert.match(text, lang === 'de' ? /(?:alten? Akte|Original)/u : /(?:old case|original)/iu);
  assert.match(text, lang === 'de' ? /Protokoll|Vermerk|vermerkt/u : /\blog\b|\bnote\b|record/u);
  assert.doesNotMatch(text, lang === 'de' ? /ist älter|keinen Signaturschlüssel/u : /is older|no signing key/u);
  assert.ok(!text.includes(cliMessages(lang).rekeyOldNotRecorded), 'not the words for an old case');
}

/** Finds the number of a seal line in a text, not as part of a longer number or word (test helper). */
const lineNumber = (n: number): RegExp => new RegExp(`(?<![\\w.])${n}(?!\\w)`, 'u');

/** How the message calls what a new line is about, in both languages. */
const KINDS: Readonly<Record<keyof Bases['newer'], string>> = { capture: 'added', 'revoked device': 'device-revoked', role: 'role-assigned' };

describe('something new in the original while "case rekey" runs', () => {
  /** What can come, each with the act that brings it; the ones with lines name their case. */
  const news = (): Array<[what: string, act: (p: Place) => Act, newer?: string]> => {
    const next = sealLines(bases.locked) + 1;
    const pub = readdirSync(join(bases.locked, 'recipients'))[0] as string;
    return [
      ...Object.entries(bases.newer).map(([what, from]): [string, (p: Place) => Act, string] => [`a ${what}`, (p) => putNewer(from, p), from]),
      ['another case.json', (p) => ({ kind: 'append', path: join(p.original, 'case.json'), text: ' \n' })],
      ['another recipient file', (p) => ({ kind: 'append', path: join(p.original, 'recipients', pub), text: '\n' })],
      ['a time-stamp', (p) => ({ kind: 'write', path: join(p.original, 'seal-stamps', '1.late.tsr'), text: 'stamp' })],
      // The note adds an event line and a line that is signed.
      ['a signature with the next number', (p) => ({ kind: 'write', path: join(p.original, 'signatures', `${next}.json`), text: '{}' })],
      ['a signature with the number of the note', (p) => ({ kind: 'write', path: join(p.original, 'signatures', `${next + 1}.json`), text: '{}' })],
    ];
  };

  for (const at of ['place-claimed', 'place-built', 'place-locked']) {
    it(`stops it at ${at}, stays there, and new lines are named`, LIMIT, async () => {
      await each(news(), ([what]) => what, async ([what, act, newer]) => {
        const lang = at === 'place-locked' ? 'de' : 'en';
        const p = await place('rekey');
        const state = p.state();
        const r = await p.run({ lang, acts: [{ at, act: act(p) }] });
        assert.ok(r.points.some((x) => x.name === at), `${at} was reached`);
        assert.notEqual(r.code, 0, 'refused');
        const now = p.state();
        const outside = (s: Record<string, string>): Record<string, string> => Object.fromEntries(Object.entries(s).filter(([n]) => !n.startsWith('original')));
        assert.deepEqual(outside(now), outside(state), 'everything the run made is gone');
        const given = part(state, 'original');
        const got = part(now, 'original');
        if (newer === undefined) {
          const changed = Object.keys({ ...given, ...got }).filter((n) => given[n] !== got[n] && got[n]?.startsWith('folder') !== true);
          assert.equal(changed.length, 1, `${what} is the only change: ${changed.join(', ')}`);
          return;
        }
        assert.deepEqual(filesOnly(stateOf(p.original)), filesOnly(stateOf(newer)), 'the new lines are still there, and nothing else');
        const [had, has] = [sealLines(bases.locked), sealLines(newer)];
        // What happened is in the first new line; the second only lists the
        // files as they are then, so naming it is not asked for.
        assert.equal(has, had + 2, 'two new lines in the seal');
        assert.match(p.words(r.err), lineNumber(had + 1), 'the new line is named');
        const kind = KINDS[what.replace(/^a /u, '') as keyof Bases['newer']];
        assert.ok(r.err.includes(`(${kind}`), `with what it is (${kind}): ${p.words(r.err)}`);
      });
    });
  }

  it('is not needed: an old line of the seal that is changed stops it as well, and the seal is named', LIMIT, async () => {
    await each((['place-claimed', 'place-built', 'place-locked'] as const).flatMap((at) => (['en', 'de'] as const).map((lang) => [at, lang] as const)), (x) => x.join(' '), async ([at, lang]) => {
      const p = await place('rekey');
      const seal = join(p.original, 'seal.jsonl');
      const state = p.state();
      const r = await p.run({ lang, acts: [{ at, act: { kind: 'first-line', path: seal } }] });
      assert.notEqual(r.code, 0, 'refused');
      assert.equal(sealLines(p.original), sealLines(bases.locked), 'no line came or went');
      const now = p.state();
      assert.notEqual(now['original/seal.jsonl'], state['original/seal.jsonl']);
      delete now['original/seal.jsonl'];
      delete state['original/seal.jsonl'];
      assert.deepEqual(now, state, 'everything else is as before');
      assert.ok(r.err.includes(cliMessages(lang).cryptProblem('original-changed', 'seal.jsonl')), r.err);
    });
  });

  it('stops it, too, when only its files are there and its line in the seal is still missing', LIMIT, async () => {
    // A program that syncs folders brings one file after the other.
    const all = (['place-claimed', 'place-built', 'place-locked'] as const).flatMap((at, i) => (['role', 'capture'] as const).map((what) => ({ at, what, lang: i === 1 ? 'de' as const : 'en' as const })));
    await each(all, ({ at, what }) => `${what} at ${at}`, async ({ at, what, lang }) => {
      const p = await place('rekey');
      const state = p.state();
      const r = await p.run({ lang, acts: [{ at, act: putHalf(bases.newer[what], p) }] });
      assert.notEqual(r.code, 0, 'refused');
      assert.ok(r.err.includes(cliMessages(lang).cryptProblem('original-changed', '').slice(0, 25)), r.err);
      assert.match(p.words(r.err), /log\/\d+\.age/u, 'the new file is named');
      const outside = (s: Record<string, string>): Record<string, string> => Object.fromEntries(Object.entries(s).filter(([n]) => !n.startsWith('original')));
      assert.deepEqual(outside(p.state()), outside(state), 'everything the run made is gone');
      restArrives(p, what);
    });
  });

  it('is named in the JSON output as well', LIMIT, async () => {
    const p = await place('rekey');
    const r = await p.run({ json: true, acts: [{ at: 'place-built', act: putNewer(bases.newer.capture, p) }] });
    assert.notEqual(r.code, 0);
    assert.match(p.words(jsonError(r)), lineNumber(sealLines(bases.locked) + 1));
  });
});

/**
 * What: Lets the rest of someone else's step arrive and shows that the
 *   original is then exactly as that step left it, and valid (test helper).
 * Why: That is lost if the run has replaced or removed one of its files.
 * Security/quality: Compares every file, not only the check's answer.
 */
function restArrives(p: Place, what: keyof Bases['newer']): void {
  for (const name of ['signatures', 'seal.jsonl']) cpSync(join(bases.newer[what], name), join(p.original, name), { recursive: true });
  assert.deepEqual(filesOnly(stateOf(p.original)), filesOnly(stateOf(bases.newer[what])), 'nothing of the other step is lost, and nothing else came');
}

/**
 * What: Runs "case rekey" where the original can get no note, and shows what
 *   must follow: without anything new in the original the new case stays and
 *   the missing note is told with its reason; with something new the run
 *   stops and takes everything back.
 * Why: The same rule holds whatever keeps the note from being written.
 * Security/quality: That lines are missing from the new case must never
 *   show only as a missing note.
 */
async function withoutNote(extra: Extra & { lang: 'de' | 'en' }, news: boolean, at: string, reason: string): Promise<void> {
  const p = await place('rekey');
  const state = p.state();
  const r = await p.run({ ...extra, ...(news ? { acts: [{ at, act: putNewer(bases.newer.role, p) }] } : {}) });
  if (!news) {
    assert.equal(r.code, 0, r.err);
    await p.finished(reason);
    assert.deepEqual(part(p.state(), 'original'), part(state, 'original'), 'the original is as before');
    noteMissing(r.err, extra.lang);
    assert.ok(r.err.includes(reason), `with the reason ${reason}: ${r.err}`);
    return;
  }
  assert.ok(r.points.some((x) => x.name === at), `${at} was reached`);
  assert.notEqual(r.code, 0, 'stopped');
  const outside = (s: Record<string, string>): Record<string, string> => Object.fromEntries(Object.entries(s).filter(([n]) => !n.startsWith('original')));
  assert.deepEqual(outside(p.state()), outside(state), 'everything the run made is gone');
  assert.deepEqual(filesOnly(stateOf(p.original)), filesOnly(stateOf(bases.newer.role)), 'what is new stays, and nothing else came');
  assert.match(p.words(r.err), lineNumber(sealLines(bases.locked) + 1), 'the new line is named');
}

describe('an original "case rekey" cannot write into', () => {
  it('gets no note; the new case stays, and the true reason is given', { ...LIMIT, skip: NO_LOCKING }, async () => {
    await each(['en', 'de'] as const, (lang) => lang, async (lang) => {
      const p = await place('rekey');
      rights(p.original, 0o555);
      const state = part(p.state(), 'original');
      const r = await p.run({ lang });
      assert.equal(r.code, 0, r.err);
      await p.finished(lang);
      assert.deepEqual(part(p.state(), 'original'), state, 'the original is as before');
      noteMissing(r.err, lang);
      assert.match(p.words(r.err), lang === 'de' ? /schreib|Schreib/u : /writ|read-only|permission/iu);
    });
  });

  it('stops it all the same when something new came', { ...LIMIT, skip: NO_LOCKING }, async () => {
    const p = await place('rekey');
    const outside = filesOnly(p.state());
    rights(p.original, 0o555);
    const r = await p.run({
      acts: [
        { at: 'place-built', act: { kind: 'rights', path: p.original, mode: 0o755 } },
        { at: 'place-built', act: putNewer(bases.newer['revoked device'], p) },
        { at: 'place-built', act: { kind: 'rights', path: p.original, mode: 0o555 } },
      ],
    });
    assert.ok(r.points.some((x) => x.name === 'place-built'), 'the point was reached');
    assert.notEqual(r.code, 0, 'refused');
    assert.deepEqual(filesOnly(stateOf(p.original)), filesOnly(stateOf(bases.newer['revoked device'])), 'the new lines are still there');
    const mine = (s: Record<string, string>): Record<string, string> => Object.fromEntries(Object.entries(s).filter(([n]) => !n.startsWith('original/')));
    assert.deepEqual(mine(filesOnly(p.state())), mine(outside), 'everything the run made is gone');
    assert.equal(existsSync(join(p.folder, 'cases')) || existsSync(join(p.folder, 'handout')), false, 'its folders, too');
    assert.match(p.words(r.err), lineNumber(sealLines(bases.locked) + 1));
  });

  /** What the user is told to do with the old case once the new one is checked, in both languages. */
  const DELETE_IT = { en: /delete it once the new one is checked/u, de: /löschen Sie sie, wenn die neue geprüft ist/u } as const;

  /** Shows that the new case stays and that the user is warned that something may be missing in it (test helper). */
  async function warned(r: Report, p: Place, lang: 'de' | 'en', names: readonly (RegExp | string)[], json = false): Promise<void> {
    assert.equal(r.code, 1, `not a full success: ${r.err}`);
    await p.finished('the new case and its key shares stay');
    // In the JSON output the texts for people are left out or go to stderr.
    const text = p.words(r.err);
    assert.match(text, KEEP_IT[lang]);
    for (const x of names) assert.ok(typeof x === 'string' ? text.includes(x) : x.test(text), `${String(x)}: ${text}`);
    assert.doesNotMatch(r.out + r.err, DELETE_IT[lang], 'no advice to delete it');
    assert.ok(r.out.includes('ptp-fp1-') || json, 'the new fingerprint is said all the same');
  }

  it('nor lock is looked at once more at the end: what came in while the new case was put in place is named', LIMIT, async () => {
    const all = (['place-compared', 'place-shares', 'place-ready', 'place-done'] as const).flatMap((at) => (Object.keys(KINDS) as Array<keyof Bases['newer']>).map((what, i) => ({ at, what, lang: i % 2 === 0 ? 'en' as const : 'de' as const, json: false })));
    await each([...all, { at: 'place-shares', what: 'role', lang: 'en', json: true } as const], ({ at, what, json }) => `${what} at ${at}${json ? ' (JSON)' : ''}`, async ({ at, what, lang, json }) => {
      const p = await place('rekey');
      const r = await p.run({ lang, json, lockFails: 'EACCES', acts: [{ at, act: putNewer(bases.newer[what], p) }] });
      assert.ok(r.points.some((x) => x.name === at), `${at} was reached`);
      const said = [lineNumber(sealLines(bases.locked) + 1), KINDS[what]];
      if (json) assert.match(String(resultOf(r)['originalChanged']), said[0] as RegExp);
      await warned(r, p, lang, said, json);
      assert.deepEqual(filesOnly(stateOf(p.original)), filesOnly(stateOf(bases.newer[what])), 'what is new stays, and nothing else came');
    });
  });

  it('nor lock, and that cannot be read afterwards, is treated the same', { ...LIMIT, skip: NO_LOCKING }, async () => {
    const all = (['place-compared', 'place-ready'] as const).flatMap((at) => ['seal.jsonl', 'case.json'].map((file) => ({ at, file, lang: file === 'case.json' ? 'de' as const : 'en' as const })));
    await each(all, ({ at, file }) => `${file} at ${at}`, async ({ at, file, lang }) => {
      const p = await place('rekey');
      const path = join(p.original, file);
      const mode = lstatSync(path).mode & 0o7777;
      const state = part(p.state(), 'original');
      const r = await p.run({ lang, lockFails: 'EACCES', acts: [{ at, act: { kind: 'rights', path, mode: 0 } }] });
      rights(path, mode);
      await warned(r, p, lang, ['<original>']);
      assert.deepEqual(part(p.state(), 'original'), state, 'the original is as before');
    });
  });

  it('for real, as the folder is read-only, is looked at once more, too', { ...LIMIT, skip: NO_LOCKING }, async () => {
    await each(['en', 'de'] as const, (lang) => lang, async (lang) => {
      const p = await place('rekey');
      rights(p.original, 0o555);
      // Another account may write where this one may not.
      const r = await p.run({
        lang,
        acts: [
          { at: 'place-shares', act: { kind: 'rights', path: p.original, mode: 0o755 } },
          { at: 'place-shares', act: putNewer(bases.newer.capture, p) },
          { at: 'place-shares', act: { kind: 'rights', path: p.original, mode: 0o555 } },
        ],
      });
      await warned(r, p, lang, [lineNumber(sealLines(bases.locked) + 1), KINDS.capture]);
    });
  });

  it('with nothing new in it ends well, with the usual advice, whether it can be locked or not', LIMIT, async () => {
    await each((['en', 'de'] as const).flatMap((lang) => [undefined, 'EACCES'].map((lockFails) => ({ lang, lockFails }))), ({ lang, lockFails }) => `${lang} ${lockFails ?? 'locked'}`, async ({ lang, lockFails }) => {
      const how = lockFails === undefined ? {} : { lockFails };
      const p = await place('rekey');
      const r = await p.run({ lang, ...how });
      assert.equal(r.code, 0, r.err);
      await p.finished(lang);
      assert.match(r.out, DELETE_IT[lang]);
      assert.doesNotMatch(r.err, KEEP_IT[lang]);
      const other = await place('rekey');
      const json = await other.run({ lang, json: true, ...how });
      assert.equal(json.code, 0, json.err);
      assert.equal('originalChanged' in resultOf(json), false);
    });
  });

  it('as its disk or quota is full gets no note, with that reason; something new stops it all the same', LIMIT, async () => {
    const all = (['ENOSPC', 'EDQUOT'] as const).flatMap((code) => (['en', 'de'] as const).flatMap((lang) => [false, true].map((news) => ({ code, lang, news }))));
    await each(all, ({ code, lang, news }) => `${code} ${lang}${news ? ' with something new' : ''}`, async ({ code, lang, news }) => {
      await withoutNote({ lang, lockFails: code }, news, 'place-built', code);
    });
  });

  it('as the note cannot be prepared gets none, with the reason; something new stops it all the same', LIMIT, async () => {
    const all = (['en', 'de'] as const).flatMap((lang) => [false, true].map((news) => ({ lang, news })));
    await each(all, ({ lang, news }) => `${lang}${news ? ' with something new' : ''}`, async ({ lang, news }) => {
      // The new case is signed by then; only the note is left to sign.
      await withoutNote({ lang, noSigningFrom: 'place-built' }, news, 'place-built', 'no signature');
      // Something new may also come after the note was tried.
      if (news) await withoutNote({ lang, noSigningFrom: 'place-built' }, news, 'place-locked', 'no signature');
    });
  });

  it('nor read any more stops it; that is not told as a missing note', { ...LIMIT, skip: NO_LOCKING }, async () => {
    const files = ['seal.jsonl', 'case.json', `recipients/${readdirSync(join(bases.locked, 'recipients'))[0] as string}`, `signatures/${readdirSync(join(bases.locked, 'signatures')).sort().at(-1) as string}`];
    const all = files.flatMap((file) => (['place-built', 'place-locked'] as const).map((at) => ({ file, at, lang: at === 'place-built' ? 'en' as const : 'de' as const })));
    await each(all, ({ file, at }) => `${file} at ${at}`, async ({ file, at, lang }) => {
      const p = await place('rekey');
      const path = join(p.original, ...file.split('/'));
      const state = p.state();
      const mode = lstatSync(path).mode & 0o7777;
      const r = await p.run({ lang, acts: [{ at, act: { kind: 'rights', path, mode: 0 } }] });
      rights(path, mode);
      refused(r, p, state, undefined, 'everything is as before');
      assert.ok(r.points.some((x) => x.name === at), `${at} was reached`);
      assert.doesNotMatch(p.words(r.err), lang === 'de' ? /nicht im Protokoll|Vermerk/u : /not in its log|\bnote\b/iu);
      assert.ok(r.err.includes(p.original), `the original is named: ${r.err}`);
    });
  });

  it('because it is from before signing keys is named as that, as ever', LIMIT, async () => {
    await each(['en', 'de'] as const, (lang) => lang, async (lang) => {
      const p = await place('rekey', bases.old);
      const state = part(p.state(), 'original');
      const r = await p.run({ lang });
      assert.equal(r.code, 0, r.err);
      await p.finished(lang);
      assert.deepEqual(part(p.state(), 'original'), state, 'the original is as before');
      assert.ok(r.err.includes(cliMessages(lang).rekeyOldNotRecorded), r.err);
    });
  });

  it('as something new came although it is locked stays whole, with the signature of the new line', LIMIT, async () => {
    // A program that syncs folders does not ask for the lock. The new line
    // has the number the note was made for, and so has its signature.
    await each(['place-ready', 'place-done'] as const, (at) => at, async (at) => {
      const p = await place('rekey');
      const r = await p.run({ acts: [{ at, act: putNewer(bases.newer.role, p) }] });
      assert.ok(r.points.some((x) => x.name === at), `${at} was reached`);
      assert.equal(r.code, 1, r.err);
      await warned(r, p, 'en', [lineNumber(sealLines(bases.locked) + 1), KINDS.role], false);
      assert.deepEqual(filesOnly(stateOf(p.original)), filesOnly(stateOf(bases.newer.role)), 'the original is as the other program left it');
      assert.equal((await checkSeal(p.original)).ok, true, 'and still passes its check');
    });
  });

  it('is not said to be complete when files came whose line in the seal is still missing; they stay', LIMIT, async () => {
    const all = (['place-compared', 'place-ready', 'place-done'] as const).flatMap((at, i) => [undefined, 'EACCES'].map((lockFails, j) => ({ at, lockFails, what: (i + j) % 2 === 0 ? 'role' as const : 'capture' as const, lang: j === 0 ? 'en' as const : 'de' as const })));
    await each(all, ({ at, lockFails, what }) => `${what} at ${at}, ${lockFails ?? 'locked'}`, async ({ at, lockFails, what, lang }) => {
      const p = await place('rekey');
      const r = await p.run({ lang, acts: [{ at, act: putHalf(bases.newer[what], p) }], ...(lockFails === undefined ? {} : { lockFails }) });
      assert.ok(r.points.some((x) => x.name === at), `${at} was reached`);
      await warned(r, p, lang, [/log\/\d+\.age/u]);
      restArrives(p, what);
    });
    // The keys of the new files can arrive before the files themselves.
    const p = await place('rekey');
    const r = await p.run({ acts: [{ at: 'place-ready', act: putHalf(bases.newer.role, p, 'keys/') }] });
    assert.equal(existsSync(join(p.original, 'log', readdirSync(join(bases.newer.role, 'log')).at(-1) as string)), false, 'only the keys came');
    await warned(r, p, 'en', [/keys\/\S+\.json/u]);
  });

  it('is not said to have changed by files that mean nothing, and what an earlier run left is cleared for the note', LIMIT, async () => {
    const p = await place('rekey');
    const left = readdirSync(join(bases.newer.role, 'log')).filter((n) => !existsSync(join(p.original, 'log', n)));
    assert.equal(left.length, 1, 'one new line of the log');
    const [name] = left as [string];
    writeFileSync(join(p.original, 'log', name), 'left by a run cut short');
    writeFileSync(join(p.original, 'items', 'left.age'), 'left as well');
    const nothing = ['.DS_Store', 'log/.DS_Store', `log/._${name}`, 'items/._x.age', 'keys/.x.tmp'];
    const r = await p.run({ acts: nothing.map((n) => ({ at: 'place-ready', act: { kind: 'write', path: join(p.original, ...n.split('/')), text: 'x' } })) });
    assert.equal(r.code, 0, r.err);
    await p.finished('the new case');
    assert.doesNotMatch(r.err, KEEP_IT.en);
    assert.equal(sealLines(p.original), sealLines(bases.locked) + 2, 'the note is there');
    assert.equal((await checkSeal(p.original)).ok, true, 'with its files');
    assert.equal(readFileSync(join(p.original, 'items', 'left.age'), 'utf8'), 'left as well', 'what is not in the way stays');
  });

  it('gets no note when a file an earlier run left is not the same any more', LIMIT, async () => {
    await each(['place-built', 'place-done'] as const, (at) => at, async (at) => {
      const p = await place('rekey');
      const [name] = readdirSync(join(bases.newer.role, 'log')).filter((n) => !existsSync(join(p.original, 'log', n))) as [string];
      const file = join(p.original, 'log', name);
      writeFileSync(file, 'half');
      const r = await p.run({ acts: [{ at, act: { kind: 'append', path: file, text: ' and whole' } }] });
      assert.notEqual(r.code, 0);
      assert.equal(readFileSync(file, 'utf8'), 'half and whole', 'it stays');
      assert.equal(sealLines(p.original), sealLines(bases.locked));
      if (at === 'place-done') await warned(r, p, 'en', [`log/${name}`]);
      else assert.ok(r.err.includes(`log/${name}`), r.err);
    });
  });

  it('as only a part of the note can be written gets none of it, and that is not taken for a change', { ...LIMIT, skip: NO_LOCKING }, async () => {
    const p = await place('rekey');
    const keys = join(p.original, 'keys');
    const mode = lstatSync(keys).mode & 0o7777;
    const before = filesOnly(stateOf(p.original));
    const r = await p.run({ acts: [{ at: 'place-done', act: { kind: 'rights', path: keys, mode: 0o555 } }] });
    rights(keys, mode);
    assert.equal(r.code, 0, r.err);
    await p.finished('the new case');
    noteMissing(r.err, 'en');
    assert.doesNotMatch(r.err, KEEP_IT.en);
    assert.deepEqual(filesOnly(stateOf(p.original)), before, 'nothing of the note is left');
  });

  it('is compared, too, when the run fails right after the new case is in place', LIMIT, async () => {
    await each(['en', 'de'] as const, (lang) => lang, async (lang) => {
      const p = await place('rekey');
      const r = await p.run({ lang, acts: [{ at: 'place-done', act: putNewer(bases.newer.capture, p) }], failPoint: 'place-done' });
      await warned(r, p, lang, [lineNumber(sealLines(bases.locked) + 1), KINDS.capture]);
    });
  });

  it('and has changed can be rekeyed again in the very way the user is told', LIMIT, async () => {
    // A new capture has to be confirmed first; the message says so.
    const all = (['role', 'capture'] as const).flatMap((what) => (['en', 'de'] as const).map((lang) => ({ what, lang })));
    await each(all, ({ what, lang }) => `${what} ${lang}`, async ({ what, lang }) => {
      const p = await place('rekey');
      const r = await p.run({ lang, acts: [{ at: 'place-done', act: putNewer(bases.newer[what], p) }] });
      await warned(r, p, lang, []);
      const line = r.err.split('\n').find((l) => KEEP_IT[lang].test(l)) ?? '';
      const told = /--case-fingerprint (ptp-fp1-\S+)/u.exec(line)?.[1];
      assert.equal(told, (await checkSeal(p.original)).signature?.fingerprint, 'the fingerprint of the old case');
      assert.match(line, lang === 'de' ? /neue Erfassungen.*zuerst mit 'case sign'.*Dann.*umschlüsseln.*bei beiden Befehlen/u : /new captures.*first with 'case sign'.*Then rekey.*with both commands/u);
      if (what === 'capture') {
        const sign = await p.other(['case', 'sign', p.original, ...opening, '--case-fingerprint', told as string], { lang });
        assert.equal(sign.code, 0, sign.err);
      }
      const again = join(p.folder, 'again');
      const second = await p.other(['case', 'rekey', p.original, again, ...opening, '--new-passphrase', 'env:NP', '--case-fingerprint', told as string], { lang });
      assert.equal(second.code, 0, second.err);
      assert.equal((await checkSeal(again)).ok, true);
    });
  });

  it('and is not signed is not advised to be rekeyed again, as this device would refuse it', LIMIT, async () => {
    await each(['en', 'de'] as const, (lang) => lang, async (lang) => {
      const p = await place('rekey', bases.old);
      const r = await p.run({ lang, acts: [{ at: 'place-ready', act: { kind: 'write', path: join(p.original, 'log', '99.age'), text: 'new' } }] });
      await warned(r, p, lang, ['log/99.age']);
      const line = r.err.split('\n').find((l) => KEEP_IT[lang].test(l)) ?? '';
      assert.doesNotMatch(line, lang === 'de' ? /--case-fingerprint|noch einmal/u : /--case-fingerprint|again/u);
    });
  });

  it('gets no note when something new came that is no line of the seal', LIMIT, async () => {
    // The lock is held, and the seal is as the note was made for: only the
    // look at the whole original at the end shows it.
    const p = await place('rekey');
    const stamp = join(p.original, 'seal-stamps', '1.tsr');
    assert.equal(existsSync(stamp), false);
    const before = filesOnly(stateOf(p.original));
    const r = await p.run({ acts: [{ at: 'place-done', act: { kind: 'write', path: stamp, text: 'a late time-stamp' } }] });
    assert.ok(r.points.some((x) => x.name === 'place-done'), 'the point was reached');
    await warned(r, p, 'en', ['seal-stamps/1.tsr']);
    const { 'seal-stamps/1.tsr': added, ...rest } = filesOnly(stateOf(p.original));
    assert.notEqual(added, undefined, 'what is new stays');
    assert.deepEqual(rest, before, 'and nothing else came');
  });

  it('because another run holds its lock stops it, and that lock stays', LIMIT, async () => {
    const p = await place('rekey');
    const holder = spawn(process.execPath, [LOCK_CHILD, p.original], { stdio: ['ignore', 'pipe', 'inherit'] });
    const ended = new Promise((resolve) => holder.once('exit', resolve));
    try {
      await new Promise<void>((resolve, reject) => {
        holder.stdout.once('data', () => resolve());
        holder.once('exit', () => reject(new Error('the holder ended early')));
      });
      const state = p.state();
      assert.ok(state['original/.lock'] !== undefined);
      const r = await p.run();
      refused(r, p, state, /lock|another run/iu, 'the lock of another run');
    } finally {
      holder.kill('SIGKILL');
      await ended;
    }
  });
});

describe('a folder with plain text that cannot be removed', () => {
  /** The folder that is left, with the plain case in it (test helper). */
  function plainFolder(p: Place): string {
    const [name, ...more] = readdirSync(p.temp);
    assert.ok(name !== undefined && more.length === 0, `one folder is left: ${readdirSync(p.temp).join(', ')}`);
    return join(p.temp, name);
  }
  /** Every command in both languages, and as JSON (test helper). */
  const runs = COMMANDS.flatMap((command) => ([['en', false], ['de', false], ['en', true]] as const).map(([lang, json]) => ({ command, lang, json })));
  const label = ({ command, lang, json }: (typeof runs)[number]): string => `${command} ${lang}${json ? ' as JSON' : ''}`;

  /**
   * What: Shows that a run whose case was put in place told everything, and
   *   where plain text is left; then removes that (test helper).
   * Why: The case is there and its key shares are plain files, so the user
   *   must learn of them whatever fails afterwards.
   * Security/quality: The case itself is checked and opened as well.
   */
  async function toldAll(r: Report, p: Place, lang: 'de' | 'en', json: boolean, code: string): Promise<void> {
    assert.equal(r.code, 1, r.err);
    const folder = plainFolder(p);
    const m = cliMessages(lang);
    const print = (await checkSeal(p.target)).signature?.fingerprint ?? '?';
    assert.equal(p.shareFiles().length, SHARE_COUNT);
    if (json) assert.equal(resultOf(r)['plainTextLeft'], folder);
    else {
      assert.ok(r.err.includes(m.plainTextLeft(folder, code)), r.err);
      for (const word of [p.target, print, ...p.shareFiles().map((n) => join(p.shares, n))]) assert.ok(r.out.includes(word), `${word}: ${r.out}`);
    }
    rmSync(folder, { recursive: true });
    await p.finished(lang);
    assert.equal((await p.other(['case', 'check', p.target])).code, 0, 'this device knows the new case');
  }

  it('is named, with everything else the user must know about the new case', LIMIT, async () => {
    await each(runs, label, async ({ command, lang, json }) => {
      const p = await place(command);
      await toldAll(await p.run({ lang, json, plainStays: 'EBUSY' }), p, lang, json, 'EBUSY');
    });
  });

  it('is named the same way when the system really refuses', { ...LIMIT, skip: NO_LOCKING }, async () => {
    await each(COMMANDS, (command) => command, async (command) => {
      const p = await place(command);
      const r = await p.run({ acts: [{ at: 'place-done', act: { kind: 'rights', path: p.temp, mode: 0o500 } }] });
      rights(p.temp, 0o700);
      await toldAll(r, p, 'en', false, 'EACCES');
    });
  });

  it('hides no warning about something new in the original', LIMIT, async () => {
    await each(runs.filter((x) => x.command === 'rekey'), label, async ({ lang, json }) => {
      const p = await place('rekey');
      const r = await p.run({ lang, json, plainStays: 'EBUSY', acts: [{ at: 'place-done', act: putNewer(bases.newer.role, p) }] });
      const said = lineNumber(sealLines(bases.locked) + 1);
      if (json) assert.match(String(resultOf(r)['originalChanged']), said);
      else {
        assert.match(p.words(r.err), said);
        assert.match(r.err, KEEP_IT[lang]);
      }
      await toldAll(r, p, lang, json, 'EBUSY');
    });
  });

  it('does not hide why a run failed, nor a key share that stays', LIMIT, async () => {
    const all = runs.flatMap((x) => [false, true].map((changed) => ({ ...x, changed })));
    await each(all, (x) => `${label(x)}${x.changed ? ' with a changed key share' : ''}`, async ({ command, lang, json, changed }) => {
      const p = await place(command);
      const r = await p.run({ lang, json, plainStays: 'EBUSY', failPoint: 'place-ready', ...(changed ? { acts: [{ at: 'place-shares', act: { kind: 'change-share', index: 1, text: 'changed by someone else' } }] } : {}) });
      assert.equal(r.code, 2, r.err);
      const folder = plainFolder(p);
      const text = json ? jsonError(r) : r.err;
      if (json) assert.ok(r.out.includes(`"plainTextLeft":${JSON.stringify(folder)}`), r.out);
      else assert.ok(text.includes(cliMessages(lang).plainTextLeft(folder, 'EBUSY')), text);
      assert.equal(p.shareFiles().length, changed ? 1 : 0);
      if (changed) assert.ok(text.includes(join(p.shares, p.shareFiles()[0] as string)), text);
      else assert.match(text, /place-ready \(EIO\)/u);
    });
  });
});
