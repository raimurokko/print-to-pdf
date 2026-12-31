/**
 * What: Tests that a move or an opening into a target which fails at any
 *   step (an error at each single file system step, an error while taking
 *   back, a stop signal, a killed process, a second run at the same time)
 *   leaves the source as it was and the target either as it was or marked
 *   incomplete, never as a part of a case that looks whole.
 * Why: The way back of a failed run is rarely taken in practice, so it
 *   must be shown here, step by step and for each kind of error.
 * Security/quality: Errors are fed in through a replaced set of file
 *   system steps that only code can pass (never an option or environment
 *   variable of the tool); signals go to a child process of its own;
 *   temporary folders only; no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstatSync, openSync, readdirSync, rmdirSync, rmSync, unlinkSync, type BigIntStats, writeFileSync } from 'node:fs';
import { appendFile, chmod, cp, link, lstat, mkdir, mkdtemp, readdir, readFile, rename, rm, rmdir, symlink, unlink, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { addToCase, checkCase, initCase } from '../src/case.ts';
import { cliMessages } from '../src/messages.ts';
import { checkOcflCase, claimCaseTarget, importLegacyCase, keepMarker, NODE_MOVE_FS, readOcflCase, releaseCaseTarget, releaseCaseTargetSync, type MoveFs } from '../src/ocflcase.ts';
import { run } from '../src/run.ts';
import { saveBundle } from '../src/writer.ts';
import { answeringAt, CHANGED, cutRename, lockedLate, lostMarkerReply, noNewMarker, renumberedLink } from './support/faults.ts';
import { renumberingFs, writeWholeSecond } from './support/stepfs.ts';

let root = '';
let source = '';
let sourceHash = '';
let env: NodeJS.ProcessEnv = {};
const PP = 'burst swarm slender curve ability various';
const SP = 'signatur-passwort-456';
/** Kinds of error fed in: no permission, disk full, across volumes, busy. */
const CODES = ['EACCES', 'ENOSPC', 'EXDEV', 'EBUSY'] as const;
const CHILD = join(import.meta.dirname, 'support', 'move-child.ts');
const OPEN_CHILD = join(import.meta.dirname, 'support', 'open-child.ts');
/** chmod does not lock a folder on Windows, and root may read anyway. */
const NO_LOCKING = process.platform === 'win32' ? 'chmod does not lock folders on Windows' : process.getuid?.() === 0 ? 'root may read locked folders' : false;
/** Longest wait for a child process, so a missing exit fails instead of hanging. */
const CHILD_LIMIT_MS = 60_000;

/** Saves one capture with the real writer (test helper). */
async function capture(out: string, n: number): Promise<string> {
  await mkdir(out, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 16, 9, 0, n));
  const url = `https://example.com/${n}`;
  const c: Capture = {
    pdf: Uint8Array.of(1, 2, n), sha256: '', suggestedName: `p${n}.pdf`, baseName: `Seite${n}`, url, finalUrl: url,
    title: `Seite ${n}`, retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, n), notes: [],
    docInfo: buildPdfDocumentInfo({ url, title: `Seite ${n}`, retrievedAt: date, offsetMinutes: 60 }),
  };
  return (await saveBundle(out, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } })).folder;
}

/** One hash over every path and file below a folder (test helper). */
async function treeHash(dir: string): Promise<string> {
  const h = createHash('sha256');
  const walk = async (d: string, rel: string): Promise<void> => {
    for (const n of (await readdir(d)).sort()) {
      const full = join(d, n);
      const info = await lstat(full);
      h.update(`${rel}/${n}:${info.isDirectory() ? 'd' : 'f'}\n`);
      if (info.isDirectory()) await walk(full, `${rel}/${n}`);
      else h.update(await readFile(full));
    }
  };
  await walk(dir, '');
  return h.digest('hex');
}

/** An error with a file system code, as Node gives it (test helper). */
function fsError(code: string): NodeJS.ErrnoException {
  const e: NodeJS.ErrnoException = new Error(`${code}: injected`);
  e.code = code;
  return e;
}

/** The real steps, each one counted and named; fails where asked (test helper). */
function steps(plan: { failAt?: number; code?: string; failTakeBack?: boolean; failTakeBackStep?: number; onTakeBack?: () => Promise<void>; beforeRename?: (to: string) => Promise<void>; afterRename?: (to: string) => Promise<void> } = {}): { fs: MoveFs; names: string[]; takeBackSteps: () => number } {
  const names: string[] = [];
  let failed = false;
  let tookBack = false;
  let backSteps = 0;
  const step = async <T>(name: string, doIt: () => Promise<T>): Promise<T> => {
    names.push(name);
    if (names.length === plan.failAt) {
      failed = true;
      throw fsError(plan.code ?? 'EACCES');
    }
    if (failed && (name.startsWith('rm') || name === 'unlink')) {
      if (!tookBack) {
        tookBack = true;
        await plan.onTakeBack?.();
      }
      backSteps += 1;
      if (plan.failTakeBack === true || backSteps === plan.failTakeBackStep) throw fsError('EBUSY');
    }
    return doIt();
  };
  return {
    names,
    takeBackSteps: () => backSteps,
    fs: {
      mkdir: async (p, o) => step('mkdir', async () => void (await mkdir(p, o))),
      writeFile: async (p, d, o) => step('writeFile', () => writeWholeSecond(p, d, o)),
      rename: async (a, b) =>
        step('rename', async () => {
          await plan.beforeRename?.(b);
          await rename(a, b);
          await plan.afterRename?.(b);
        }),
      // Files are placed as a second name (then the first goes); the same
      // hooks run around it as around a folder's move.
      link: async (a, b) =>
        step('link', async () => {
          await plan.beforeRename?.(b);
          await link(a, b);
          await plan.afterRename?.(b);
        }),
      rm: async (p, o) => step('rm', () => rm(p, o)),
      rmdir: async (p) => step('rmdir', () => rmdir(p)),
      unlink: async (p) => step('unlink', () => unlink(p)),
      lstat: async (p) => lstat(p, { bigint: true }),
      readdir: async (p) => readdir(p),
      rmSync: (p, o) => rmSync(p, o),
      rmdirSync: (p) => rmdirSync(p),
      unlinkSync: (p) => unlinkSync(p),
      lstatSync: (p) => lstatSync(p, { bigint: true }),
      readdirSync: (p) => readdirSync(p),
      writeFileSync: (p, d, o) => writeFileSync(p, d, o),
      createSync: (p, mode) => openSync(p, 'wx+', mode),
      fillSync: (_p, handle, d) => writeFileSync(handle, d),
    },
  };
}

/** A target that does not exist yet, or one the user made with a system file in it. */
async function target(name: string, userMade: boolean): Promise<string> {
  const t = join(root, name);
  if (userMade) {
    await mkdir(t);
    await writeFile(join(t, '.DS_Store'), 'finder');
  }
  return t;
}

/** Whether a path exists (test helper). */
async function exists(p: string): Promise<boolean> {
  return lstat(p).then(() => true, () => false);
}

/**
 * Writes new text of the same size into a file and, if asked, sets its
 * change time back exactly as it was, so only the status change time shows
 * the change (test helper).
 */
async function sameSizeSetBack(file: string, text: string, setBack: boolean): Promise<void> {
  const before = await lstat(file, { bigint: true });
  assert.equal(BigInt(Buffer.byteLength(text)), before.size, 'the same size');
  await new Promise((resolve) => setTimeout(resolve, 20));
  await writeFile(file, text);
  if (!setBack) return;
  // The run's files carry a whole second as change time (writeWholeSecond),
  // so it can be set back exactly on every system.
  const second = Number(before.mtimeNs / 1_000_000_000n);
  await utimes(file, second, second);
  assert.equal((await lstat(file, { bigint: true })).mtimeNs, before.mtimeNs, 'the change time is exactly as before');
}

/** The source is unchanged and still passes its check. */
async function sourceIntact(): Promise<void> {
  assert.equal(await treeHash(source), sourceHash, 'the source is byte for byte as before');
  assert.equal((await checkCase(source)).ok, true, 'the source still passes its check');
}

/** The target is exactly as before the run: gone, or only the user's system file. */
async function targetAsBefore(t: string, userMade: boolean): Promise<void> {
  if (!userMade) {
    assert.equal(await exists(t), false, `${t}: a folder made by the run is removed`);
    return;
  }
  assert.deepEqual(await readdir(t), ['.DS_Store'], `${t}: only the user's own entries stay`);
  assert.equal(await readFile(join(t, '.DS_Store'), 'utf8'), 'finder');
}

/**
 * The rule that holds after any run: the target holds no case at all, or
 * carries the marker (refused by every command), or is a whole case that
 * passes its check; never part of a case without the marker.
 */
async function neverPartWithoutMarker(t: string): Promise<'none' | 'marked' | 'whole'> {
  if (!(await exists(t))) return 'none';
  const entries = await readdir(t);
  if (entries.includes('.incomplete')) return 'marked';
  const ours = entries.filter((n) => n !== '.DS_Store');
  if (ours.length === 0) return 'none';
  assert.equal((await checkOcflCase(t)).ok, true, `${t}: entries without a marker must be a whole case (${ours.join(', ')})`);
  return 'whole';
}

/**
 * The entries a message names between "open" and "close", in its order;
 * they must be exactly those left in the target, the marker aside (test
 * helper). The order is that of the file system, so it is not compared.
 */
async function leftNamed(t: string, text: string, open: string, close: string): Promise<string[]> {
  const named = text.split(open)[1]?.split(close)[0]?.split(', ') ?? [];
  const left = (await readdir(t)).filter((n) => n !== '.incomplete');
  assert.ok(left.includes('case.json') && left.includes('ocfl'), left.join(', '));
  assert.deepEqual([...named].sort(), left.sort(), text);
  return named;
}

/** Runs the command line; exit code and error text (test helper). */
async function cli(args: string[]): Promise<{ code: number; text: string }> {
  const err: string[] = [];
  const code = await run([...args, '--lang', 'en', '--no-timestamp', '--no-device'], env, { out: () => undefined, err: (t) => err.push(t) });
  return { code, text: err.join('\n') };
}

let stepCount = 0;
let stepNames: string[] = [];
/** Step numbers that place an entry in the target (a file's link, a folder's move). */
const places = (): number[] => stepNames.flatMap((n, i) => (n === 'link' || n === 'rename' ? [i + 1] : []));
const firstPlace = (): number => places()[0] as number;
const lastPlace = (): number => places()[places().length - 1] as number;
/** The same step in a target the user made: step 1, making the target folder, does not happen there (test helper). */
const stepIn = (at: number, userMade: boolean): number => (userMade ? at - 1 : at);

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-rollback-'));
  env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg'), PP, SP };
  source = join(root, 'older');
  await initCase(source, {});
  await addToCase(source, await capture(join(root, 'loose'), 1));
  await addToCase(source, await capture(join(root, 'loose'), 2));
  sourceHash = await treeHash(source);
  // A run without errors, counting its steps: the battery fails each one.
  const counted = steps();
  const t = join(root, 'whole');
  await importLegacyCase(source, t, { fs: counted.fs });
  assert.equal((await checkOcflCase(t)).ok, true);
  stepCount = counted.names.length;
  stepNames = counted.names;
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

describe('a move that fails at one step takes back everything', () => {
  it('counts the steps of a move (claim, working folder, first files, each move up, clean-up)', () => {
    // The battery below is only as good as this list: it must hold every
    // kind of step, and at least two moves up.
    assert.equal(stepNames[0], 'mkdir', 'step 1 makes the target folder (see stepIn)');
    for (const kind of ['mkdir', 'writeFile', 'link', 'rename', 'unlink', 'rm']) assert.ok(stepNames.includes(kind), `${kind} in ${stepNames.join(',')}`);
    assert.ok(places().length >= 3, stepNames.join(','));
  });

  it('for every step and every kind of error, in a new and in a user-made target', async () => {
    let runs = 0;
    for (let i = 1; i <= stepCount; i += 1) {
      for (const code of CODES) {
        for (const userMade of [false, true]) {
          if (stepIn(i, userMade) === 0) continue;
          const t = await target(`fail-${i}-${code}-${userMade ? 'user' : 'new'}`, userMade);
          const s = steps({ failAt: stepIn(i, userMade), code });
          // Reported as a failed move naming the system's code, never as a
          // problem reading the source.
          await assert.rejects(importLegacyCase(source, t, { fs: s.fs }), (e: unknown) => (e as { reason?: string }).reason === 'move-failed' && (e as Error).message.includes(code), `step ${i} (${stepNames[i - 1]}) ${code}`);
          await targetAsBefore(t, userMade);
          assert.equal(await neverPartWithoutMarker(t), 'none');
          runs += 1;
        }
      }
    }
    await sourceIntact();
    assert.equal(runs, (stepCount * 2 - 1) * CODES.length);
  });

  it('keeps the marker, refuses every command and says which folder when taking back fails', async () => {
    for (let i = 1; i <= stepCount; i += 1) {
      const t = await target(`stuck-${i}`, i % 2 === 0);
      const s = steps({ failAt: stepIn(i, i % 2 === 0), failTakeBack: true });
      const error = await importLegacyCase(source, t, { fs: s.fs }).then(() => undefined, (e: unknown) => e as Error & { reason?: string });
      assert.ok(error !== undefined, `step ${i} must fail`);
      const state = await neverPartWithoutMarker(t);
      // Failing while claiming leaves no marker and nothing of a case; any
      // later step keeps the marker and says so with the folder's name.
      if (state === 'marked') {
        assert.equal(error.reason, 'incomplete', `step ${i}: ${error.message}`);
        assert.ok(error.message.includes(t), 'the message names the folder');
        assert.match(error.message, /taking back failed/u);
        await assert.rejects(readOcflCase(t), (e: unknown) => (e as { reason?: string }).reason === 'incomplete' || (e as { reason?: string }).reason === 'not-a-case');
        const again = await importLegacyCase(source, t).then(() => undefined, (e: unknown) => e as { reason?: string });
        assert.equal(again?.reason, 'incomplete', 'a new run into the same folder is refused');
        const check = await cli(['case', 'check', t]);
        assert.notEqual(check.code, 0, 'case check refuses it');
      } else assert.equal(state, 'none', `step ${i}`);
    }
    await sourceIntact();
  });

  it('refuses a second run into the same target while the first takes back its work', async () => {
    for (const i of [firstPlace(), lastPlace(), stepCount]) {
      const t = await target(`second-${i}`, false);
      let second: { reason?: string } | undefined;
      const s = steps({
        failAt: i,
        onTakeBack: async () => {
          second = await importLegacyCase(source, t).then(() => ({}), (e: unknown) => e as { reason?: string });
        },
      });
      await assert.rejects(importLegacyCase(source, t, { fs: s.fs }));
      assert.equal(second?.reason, 'incomplete', `step ${i}: the second run is refused`);
      await targetAsBefore(t, false);
    }
    await sourceIntact();
  });

  it('never removes an entry someone else put into the target during the move', async () => {
    const t = await target('foreign', false);
    const s = steps({
      beforeRename: async (to) => {
        if (basename(to) !== 'ocfl') return;
        await mkdir(join(t, 'ocfl'), { recursive: true });
        await writeFile(join(t, 'ocfl', 'user.txt'), 'mine');
      },
    });
    // Windows answers EPERM, which does not say why: the marker stays then.
    const unsure = process.platform === 'win32';
    await assert.rejects(importLegacyCase(source, t, { fs: s.fs }), (e: unknown) => (e as { reason?: string }).reason === (unsure ? 'foreign-left' : 'exists'));
    assert.equal(await readFile(join(t, 'ocfl', 'user.txt'), 'utf8'), 'mine', "the other entry and its file stay");
    assert.deepEqual((await readdir(t)).sort(), unsure ? ['.incomplete', 'ocfl'] : ['ocfl'], 'what the run placed and its working folder are gone');
    await sourceIntact();
  });

  it('takes back only what it made: a file put into a placed folder, or a placed file changed, stays and is named', async () => {
    const lastRename = lastPlace();
    const firstRm = stepNames.indexOf('rm', lastRename) + 1;
    // A file of someone else inside the placed storage folder.
    const into = await target('foreign-inside', false);
    const a = steps({
      failAt: firstRm,
      afterRename: async (to) => {
        if (basename(to) === 'ocfl') await writeFile(join(into, 'ocfl', 'user.txt'), 'mine');
      },
    });
    const e1 = await importLegacyCase(source, into, { fs: a.fs }).then(() => undefined, (e: unknown) => e as Error & { reason?: string });
    assert.equal(e1?.reason, 'foreign-left', e1?.message);
    assert.match(e1?.message ?? '', /ocfl\/user\.txt/u);
    assert.equal(await readFile(join(into, 'ocfl', 'user.txt'), 'utf8'), 'mine', 'the other file stays byte for byte');
    assert.deepEqual((await readdir(into)).sort(), ['.incomplete', 'ocfl'], 'everything the run made is gone, only the marker stays with it');
    assert.deepEqual(await readdir(join(into, 'ocfl')), ['user.txt']);
    // A placed file someone wrote to after the move.
    const changed = await target('changed-placed', false);
    const b = steps({
      failAt: firstRm,
      afterRename: async (to) => {
        if (basename(to) === 'AKTE.txt') await appendFile(to, 'note of someone else\n');
      },
    });
    const e2 = await importLegacyCase(source, changed, { fs: b.fs }).then(() => undefined, (e: unknown) => e as Error & { reason?: string });
    assert.equal(e2?.reason, 'foreign-left', e2?.message);
    assert.match(await readFile(join(changed, 'AKTE.txt'), 'utf8'), /note of someone else/u, 'the changed file stays');
    assert.deepEqual((await readdir(changed)).sort(), ['.incomplete', 'AKTE.txt']);
    await sourceIntact();
  });

  it('keeps the marker whenever one single step of taking back fails', async () => {
    let tried = 0;
    for (const at of [firstPlace(), lastPlace(), stepCount]) {
      const counting = steps({ failAt: at });
      await assert.rejects(importLegacyCase(source, await target(`count-back-${at}`, false), { fs: counting.fs }));
      const backSteps = counting.takeBackSteps();
      assert.ok(backSteps >= 2, `step ${at}: ${backSteps} steps to take back`);
      for (let k = 1; k <= backSteps; k += 1) {
        const userMade = k % 2 === 0;
        const t = await target(`back-${at}-${k}`, userMade);
        const s = steps({ failAt: stepIn(at, userMade), failTakeBackStep: k });
        await assert.rejects(importLegacyCase(source, t, { fs: s.fs }));
        const state = await neverPartWithoutMarker(t);
        if (state === 'none' && userMade) assert.deepEqual(await readdir(t), ['.DS_Store'], `step ${at}, take-back step ${k}`);
        tried += 1;
      }
    }
    assert.ok(tried >= 6);
    await sourceIntact();
  });

  it('gives a handed-over claim back when the source is refused', async () => {
    const broken = join(root, 'broken-source');
    await cp(source, broken, { recursive: true });
    const member = (await readdir(broken)).find((n) => n.endsWith('__ptp')) as string;
    const file = (await readdir(join(broken, member))).find((n) => n.endsWith('.json')) as string;
    await writeFile(join(broken, member, file), '{"changed":true}');
    for (const userMade of [false, true]) {
      const t = await target(`refused-source-${userMade ? 'user' : 'new'}`, userMade);
      // Moving a case points to its check; opening an encrypted one, which
      // allows key shares, has no case the user could check yet.
      for (const [allowKeyShares, reason] of [[false, 'not-passed'], [true, 'broken']] as const) {
        const claim = await claimCaseTarget(t);
        await assert.rejects(importLegacyCase(broken, t, { claimed: claim, allowKeyShares }), (e: unknown) => (e as { reason?: string }).reason === reason);
        await targetAsBefore(t, userMade);
      }
    }
  });

  it('keeps an empty parent folder that was there before, whichever step fails', async () => {
    const parent = join(root, 'empty-parent');
    await mkdir(parent);
    // Steps 1 to 3 make the three folders, step 4 writes the marker.
    for (const failAt of [1, 2, 3, 4]) {
      const s = steps({ failAt, code: 'ENOSPC' });
      await assert.rejects(importLegacyCase(source, join(parent, 'a', 'b', 'c'), { fs: s.fs }), (e: unknown) => (e as { reason?: string }).reason === 'move-failed');
      assert.equal(s.names[failAt - 1], failAt === 4 ? 'writeFile' : 'mkdir');
      assert.deepEqual(await readdir(parent), [], `step ${failAt}: the folders made below it are gone, the parent stays`);
    }
  });

  it('keeps an existing entry, and the marker, when a failed move does not say why (EPERM on Windows)', async () => {
    const t = await target('taken-eperm', false);
    const s = steps({
      beforeRename: async (to) => {
        if (basename(to) !== 'ocfl') return;
        await mkdir(join(t, 'ocfl'), { recursive: true });
        await writeFile(join(t, 'ocfl', 'user.txt'), 'mine');
      },
    });
    const real = s.fs.rename;
    const fs: MoveFs = {
      ...s.fs,
      rename: async (a, b) => {
        await real(a, b).catch((error: unknown) => {
          // As Windows answers a rename onto an existing folder.
          const e: NodeJS.ErrnoException = new Error(`EPERM: ${(error as Error).message}`);
          e.code = 'EPERM';
          throw e;
        });
      },
    };
    await assert.rejects(importLegacyCase(source, t, { fs }), (e: unknown) => (e as { reason?: string }).reason === 'foreign-left');
    assert.equal(await readFile(join(t, 'ocfl', 'user.txt'), 'utf8'), 'mine');
    assert.deepEqual((await readdir(t)).sort(), ['.incomplete', 'ocfl']);
  });

  it('says that a name is taken, and leaves no marker, when the entry there cannot be its own', async () => {
    // The entry of someone else turns up in the very moment of the move.
    // "text": a file, "folder": a folder with a file of theirs in it.
    const cases = [['ocfl', 'folder', 'ENOTEMPTY'], ['ocfl', 'folder', 'EEXIST'], ['ocfl', 'text', 'ENOTDIR'], ['case.json', 'folder', 'EISDIR'], ['case.json', 'text', 'link EEXIST'], ['case.json', 'text', 'link ENOTSUP'], ['case.json', 'folder', 'link EEXIST']] as const;
    for (const [which, what, answer] of cases) {
      const t = await target(`taken-${which}-${what}-${answer}`, false);
      const s = steps();
      const theirs = what === 'text' ? join(t, which) : join(t, which, 'user.txt');
      const turnsUp = async (code: string): Promise<never> => {
        if (what === 'folder') await mkdir(join(t, which));
        await writeFile(theirs, 'mine');
        throw fsError(code);
      };
      const byLink = answer.startsWith('link ');
      const fs: MoveFs = {
        ...s.fs,
        link: async (a, b) => (basename(b) !== which ? s.fs.link(a, b) : byLink ? turnsUp(answer.slice(5)) : Promise.reject(fsError('ENOTSUP'))),
        rename: async (a, b) => (basename(b) === which && !byLink ? turnsUp(answer) : s.fs.rename(a, b)),
      };
      const e = await importLegacyCase(source, t, { fs }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
      assert.equal(e?.reason, 'exists', `${which}, ${what}, ${answer}: ${e?.message}`);
      assert.equal(await readFile(theirs, 'utf8'), 'mine');
      assert.deepEqual(await readdir(t), [which]);
    }
    await sourceIntact();
  });

  it('keeps the marker when a drive renames by copying and stops half way, whatever it answers', async () => {
    for (const code of ['EIO', 'EPERM', 'ENOTEMPTY', 'EEXIST']) {
      for (const which of ['ocfl', 'case.json']) {
        for (const part of [true, false]) {
          const t = await target(`cut-${code}-${which}-${part ? 'part' : 'empty'}`, false);
          const base = steps().fs;
          const fs = cutRename({ ...base, link: async () => Promise.reject(fsError('ENOTSUP')) }, which, code, part);
          const e = await importLegacyCase(source, t, { fs }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
          assert.equal(e?.reason, 'foreign-left', `${code}, ${which}: ${e?.message}`);
          assert.match(e?.message ?? '', new RegExp(which.replace('.', '\\.'), 'u'), 'the entry is named');
          assert.deepEqual((await readdir(t)).sort(), ['.incomplete', which].sort(), `${code}, ${which}`);
        }
      }
    }
    await sourceIntact();
  });

  it('keeps the marker when a second name was made, an error came back, and it shows another number', async () => {
    for (const code of ['EIO', 'EPERM', 'ENOTSUP', 'EEXIST']) {
      for (const which of ['case.json', 'AKTE.txt']) {
        const t = await target(`relink-${code}-${which}`, false);
        const e = await importLegacyCase(source, t, { fs: renumberedLink(steps().fs, which, code) }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
        assert.equal(e?.reason, 'foreign-left', `${code}, ${which}: ${e?.message}`);
        assert.deepEqual((await readdir(t)).sort(), ['.incomplete', which].sort(), `${code}, ${which}`);
      }
    }
    await sourceIntact();
  });

  it('says "taken" for an entry in place of its own only if that entry cannot be its own', async () => {
    // The step answers with "code" after "make" put something at the new name.
    const text = async (from: string, to: string, change: (s: string) => string): Promise<void> => writeFile(to, change(await readFile(from, 'utf8')));
    const copy = async (from: string, to: string): Promise<void> => cp(from, to, { recursive: true });
    const cases: ReadonlyArray<{ name: string; which: 'case.json' | 'ocfl'; code: string; make: (from: string, to: string) => Promise<void>; see?: (there: BigIntStats, own: BigIntStats) => void; unlisted?: true; reason: string }> = [
      { name: 'a part, and an error that does not say "taken"', which: 'case.json', code: 'EIO', make: async (_a, b) => writeFile(b, '{'), reason: 'foreign-left' },
      { name: 'the same file number, another change time', which: 'case.json', code: 'EEXIST', make: async (a, b) => link(a, b), see: (i) => void (i.mtimeNs += 1n), reason: 'foreign-left' },
      { name: 'another size, the same change time', which: 'case.json', code: 'EEXIST', make: async (a, b) => text(a, b, () => 'short'), see: (i, own) => void (i.mtimeNs = own.mtimeNs), reason: 'exists' },
      { name: 'the same size, another change time', which: 'case.json', code: 'EEXIST', make: async (a, b) => text(a, b, (s) => s.replace(/./u, 'X')), reason: 'exists' },
      { name: 'a folder that cannot be listed', which: 'ocfl', code: 'ENOTEMPTY', make: copy, unlisted: true, reason: 'foreign-left' },
      {
        name: 'its own entries with one of someone else among them',
        which: 'ocfl',
        code: 'ENOTEMPTY',
        make: async (a, b) => {
          await copy(a, b);
          await writeFile(join(b, 'user.txt'), 'mine');
        },
        reason: 'foreign-left',
      },
      {
        name: 'the old name is gone',
        which: 'ocfl',
        code: 'ENOTEMPTY',
        make: async (a, b) => {
          await rename(a, `${a}-x`);
          await mkdir(b);
          await writeFile(join(b, 'part'), 'x');
        },
        reason: 'foreign-left',
      },
      { name: 'nothing is there', which: 'ocfl', code: 'ENOTEMPTY', make: async () => undefined, reason: 'move-failed' },
    ];
    for (const [i, c] of cases.entries()) {
      const t = await target(`whose-${i}`, false);
      const fs = answeringAt(steps().fs, join(t, c.which), c.code, c.make, c.see);
      const e = await importLegacyCase(source, t, { fs: c.unlisted === undefined ? fs : { ...fs, readdir: async (p) => (p === join(t, c.which) ? Promise.reject(fsError('EIO')) : fs.readdir(p)) } }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
      assert.equal(e?.reason, c.reason, `${c.name}: ${e?.message}`);
      if (c.reason === 'move-failed') await targetAsBefore(t, false);
      else assert.deepEqual((await readdir(t)).sort(), c.reason === 'exists' ? [c.which] : ['.incomplete', c.which].sort(), c.name);
    }
    await sourceIntact();
  });

  it('never counts a marker it cannot look at as removed', async () => {
    const hidden = (fs: MoveFs, mark: string): MoveFs => {
      const no = (p: string): void => {
        if (p === mark) throw fsError('EIO');
      };
      return {
        ...fs,
        rm: async (p, o) => {
          no(p);
          return fs.rm(p, o);
        },
        rmSync: (p, o) => {
          no(p);
          fs.rmSync(p, o);
        },
        lstatSync: (p) => {
          no(p);
          return fs.lstatSync(p);
        },
      };
    };
    // A whole move: the marker stays, so the run must not say that it is done.
    const t = await target('hidden-mark', false);
    await assert.rejects(importLegacyCase(source, t, { fs: hidden(steps().fs, join(t, '.incomplete')) }), (e: unknown) => (e as { reason?: string }).reason === 'incomplete');
    assert.equal(await neverPartWithoutMarker(t), 'marked');
    // Giving a claim back, on an error and on a stop signal.
    const u = await target('hidden-mark-claim', true);
    const claim = await claimCaseTarget(u);
    const fs = hidden(NODE_MOVE_FS, join(claim.target, '.incomplete'));
    await assert.rejects(releaseCaseTarget(claim, fs), /EIO/u);
    assert.throws(() => releaseCaseTargetSync(claim, fs), /EIO/u);
    assert.equal(await exists(join(u, '.incomplete')), true);
    await sourceIntact();
  });

  it('gives a claim back, folder included, when only the reply about its marker was lost', async () => {
    for (const how of ['error', 'signal'] as const) {
      const t = await target(`lost-mark-claim-${how}`, false);
      const claim = await claimCaseTarget(t);
      if (how === 'error') await releaseCaseTarget(claim, lostMarkerReply(NODE_MOVE_FS));
      else releaseCaseTargetSync(claim, lostMarkerReply(NODE_MOVE_FS));
      await targetAsBefore(t, false);
    }
  });

  it('tells a missing marker from one it cannot look at', async () => {
    // What making it answers, what looking at it answers, what is then known.
    const table = [
      ['EEXIST', 'file', 'there'], ['EEXIST', 'EIO', 'there'], ['EEXIST', 'ENOENT', 'missing'], ['EEXIST', 'link', 'missing'],
      ['EACCES', 'file', 'there'], ['EACCES', 'ENOENT', 'missing'], ['EACCES', 'link', 'missing'], ['EACCES', 'EACCES', 'unknown'], ['EIO', 'EIO', 'unknown'],
    ] as const;
    const t = await target('mark-state', true);
    assert.equal(keepMarker(t), 'there', 'made anew');
    const file = lstatSync(join(t, '.incomplete'), { bigint: true });
    // Making a link needs a right of its own on Windows, so it is only shown.
    const linked = Object.assign(Object.create(file) as BigIntStats, { isSymbolicLink: () => true });
    for (const [make, look, known] of table) {
      const fs: MoveFs = {
        ...NODE_MOVE_FS,
        writeFileSync: () => {
          throw fsError(make);
        },
        lstatSync: () => {
          if (look === 'file') return file;
          if (look === 'link') return linked;
          throw fsError(look);
        },
      };
      assert.equal(keepMarker(t, fs), known, `${make}, ${look}`);
    }
  });

  it('says that the marker could not be checked when the target cannot be read any more', { skip: NO_LOCKING }, async () => {
    const at = stepNames.indexOf('rm', lastPlace()) + 1;
    for (const lang of ['de', 'en'] as const) {
      const t = await target(`mark-locked-${lang}`, false);
      const err: string[] = [];
      let code: number;
      try {
        // Really locked, when the run starts to take back.
        code = await run(['case', 'migrate', source, t, '--lang', lang, '--no-timestamp', '--no-device'], env, { out: () => undefined, err: (x) => err.push(x) }, { moveFs: steps({ failAt: at, onTakeBack: () => chmod(t, 0) }).fs });
      } finally {
        await chmod(t, 0o755);
      }
      const text = err.join('\n');
      assert.notEqual(code, 0);
      assert.match(text, lang === 'de' ? /gescheitert, .* Ob die Markierung \.incomplete da ist, konnte nicht geprüft werden: .* entschlüsselte\. .* räumen Sie ihn auf/u : /failed, .* it could not be checked whether the marker \.incomplete is there: .* decrypted\. .* clean it up/u);
      assert.ok(text.includes(t), text);
      assert.doesNotMatch(text, /\.incomplete (bleibt|stays|fehlt|is missing)/u);
      assert.equal(await neverPartWithoutMarker(t), 'marked');
    }
    await sourceIntact();
  });

  it('names what stays, too, when the target cannot be read any more while it takes back', { skip: NO_LOCKING }, async () => {
    const at = stepNames.indexOf('rm', lastPlace()) + 1;
    for (const lang of ['de', 'en'] as const) {
      const t = await target(`mark-late-${lang}`, false);
      const err: string[] = [];
      let code: number;
      try {
        // Locked only once the working folder is gone: taking back goes on,
        // but can neither look at the placed entries nor at the marker.
        code = await run(['case', 'migrate', source, t, '--lang', lang, '--no-timestamp', '--no-device'], env, { out: () => undefined, err: (x) => err.push(x) }, { moveFs: lockedLate(steps({ failAt: at }).fs) });
      } finally {
        await chmod(t, 0o755);
      }
      const text = err.join('\n');
      assert.notEqual(code, 0);
      const named = await leftNamed(t, text, `${t}: `, '. ');
      assert.ok(text.includes(cliMessages(lang).caseProblem('marker-unknown', `${t}: ${named.join(', ')}`)), text);
      assert.equal(await neverPartWithoutMarker(t), 'marked');
    }
    await sourceIntact();
  });

  it('counts the marker as removed when it is gone although an error came back', async () => {
    const t = await target('lost-mark', false);
    await importLegacyCase(source, t, { fs: lostMarkerReply(steps().fs) });
    assert.equal(await neverPartWithoutMarker(t), 'whole');
    // Also while taking back: nothing is left, and nothing else is said.
    const u = await target('lost-mark-back', false);
    const e = await importLegacyCase(source, u, { fs: lostMarkerReply(steps({ failAt: lastPlace(), code: 'ENOSPC' }).fs) }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
    assert.equal(e?.reason, 'move-failed', e?.message);
    await targetAsBefore(u, false);
    await sourceIntact();
  });

  it('makes a missing marker anew before it takes back and before it says that the marker stays', async () => {
    const at = stepNames.indexOf('rm', lastPlace()) + 1;
    for (const when of ['before', 'during'] as const) {
      for (const what of ['failing step', 'other file'] as const) {
        const t = await target(`mark-gone-${when}-${what}`, false);
        const mark = join(t, '.incomplete');
        let atStart = false;
        const s = steps({
          failAt: at,
          ...(what === 'failing step' ? { failTakeBackStep: 2 } : {}),
          onTakeBack: async () => {
            atStart = await exists(mark);
            if (when === 'during') await rm(mark);
            if (what === 'other file') await writeFile(join(t, 'ocfl', 'user.txt'), 'mine');
          },
        });
        let first = true;
        const fs: MoveFs = {
          ...s.fs,
          rm: async (p, o) => {
            // Someone removes the marker right before the step that fails.
            if (first && when === 'before') await rm(mark);
            first = false;
            return s.fs.rm(p, o);
          },
        };
        const e = await importLegacyCase(source, t, { fs }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
        assert.equal(atStart, true, `${when}, ${what}: marked while it takes back`);
        assert.equal(e?.reason, what === 'failing step' ? 'incomplete' : 'foreign-left', e?.message);
        assert.equal(await neverPartWithoutMarker(t), 'marked', `${when}, ${what}`);
      }
    }
    await sourceIntact();
  });

  it('never says that the marker stays when it is missing and cannot be made anew', async () => {
    const at = stepNames.indexOf('rm', lastPlace()) + 1;
    for (const what of ['failing step', 'other file', 'link'] as const) {
      // Making a link needs a right of its own on Windows.
      if (what === 'link' && process.platform === 'win32') continue;
      for (const lang of ['de', 'en'] as const) {
        const t = await target(`no-mark-${what}-${lang}`, false);
        const mark = join(t, '.incomplete');
        const s = steps({
          failAt: at,
          ...(what === 'failing step' ? { failTakeBackStep: 2 } : {}),
          onTakeBack: async () => {
            await rm(mark);
            if (what === 'link') await symlink(join(root, 'nowhere'), mark);
            if (what !== 'failing step') await writeFile(join(t, 'ocfl', 'user.txt'), 'mine');
          },
        });
        const err: string[] = [];
        const code = await run(['case', 'migrate', source, t, '--lang', lang, '--no-timestamp', '--no-device'], env, { out: () => undefined, err: (x) => err.push(x) }, { moveFs: what === 'link' ? s.fs : noNewMarker(s.fs) });
        const text = err.join('\n');
        assert.notEqual(code, 0);
        assert.match(text, lang === 'de' ? /gescheitert, .* Die Markierung \.incomplete fehlt und ließ sich nicht neu anlegen: .* entschlüsselte\. .* räumen Sie ihn auf/u : /failed, .* the marker \.incomplete is missing and could not be made again: .* decrypted\. .* clean it up/u);
        assert.ok(text.includes(t), text);
        if (what !== 'failing step') assert.ok(text.includes('ocfl/user.txt'), text);
        assert.doesNotMatch(text, /\.incomplete (bleibt|stays)|als unfertig markiert|marked as unfinished/u);
        assert.equal(await exists(join(root, 'nowhere')), false, 'a link is never followed');
      }
    }
    await sourceIntact();
  });

  it('never replaces a file of the same name put into the target during the move, and keeps it', async () => {
    for (const name of ['case.json', 'AKTE.txt']) {
      const t = await target(`same-name-${name}`, false);
      const s = steps({
        beforeRename: async (to) => {
          if (basename(to) === name) await writeFile(to, 'USER FILE');
        },
      });
      // Taken: the run stops and says so, it does not report a whole case.
      await assert.rejects(importLegacyCase(source, t, { fs: s.fs }), (e: unknown) => (e as { reason?: string }).reason === 'exists' && (e as Error).message.includes(name));
      assert.equal(await readFile(join(t, name), 'utf8'), 'USER FILE', `${name}: the other file stays byte for byte`);
      assert.deepEqual(await readdir(t), [name], `${name}: everything the run made is gone`);
    }
    await sourceIntact();
  });

  it('moves files onto a free name where the file system has no hard links (FAT, exFAT)', async () => {
    for (const code of ['EPERM', 'ENOTSUP', 'EISDIR']) {
      const t = await target(`no-links-${code}`, true);
      const s = steps();
      const fs: MoveFs = { ...s.fs, link: async () => Promise.reject(fsError(code)) };
      await importLegacyCase(source, t, { fs });
      assert.equal(await neverPartWithoutMarker(t), 'whole', code);
      assert.ok(s.names.filter((n) => n === 'rename').length >= 3, s.names.join(','));
      // Taken there too: a file of the same name is kept, not replaced.
      const u = await target(`no-links-taken-${code}`, false);
      const v = steps();
      const noLinks = async (_from: string, to: string): Promise<void> => {
        if (basename(to) === 'case.json') await writeFile(to, 'USER FILE');
        throw fsError(code);
      };
      await assert.rejects(importLegacyCase(source, u, { fs: { ...v.fs, link: noLinks } }), (e: unknown) => (e as { reason?: string }).reason === 'exists');
      assert.equal(await readFile(join(u, 'case.json'), 'utf8'), 'USER FILE');
    }
    await sourceIntact();
  });

  it('keeps a placed file changed at the same size, also with its change time set back', async () => {
    const lastAt = lastPlace();
    const firstRm = stepNames.indexOf('rm', lastAt) + 1;
    for (const setBack of [false, true]) {
      const t = await target(`same-size-${setBack ? 'set-back' : 'plain'}`, false);
      let akte = '';
      const s = steps({
        failAt: firstRm,
        onTakeBack: async () => {
          const file = join(t, 'AKTE.txt');
          const text = await readFile(file, 'utf8');
          akte = `${text.slice(0, -1)}X`;
          await sameSizeSetBack(file, akte, setBack);
        },
      });
      const e = await importLegacyCase(source, t, { fs: s.fs }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
      assert.equal(e?.reason, 'foreign-left', e?.message);
      assert.match(e?.message ?? '', /AKTE\.txt/u);
      assert.equal(await readFile(join(t, 'AKTE.txt'), 'utf8'), akte, 'the changed file stays byte for byte');
      assert.deepEqual((await readdir(t)).sort(), ['.incomplete', 'AKTE.txt']);
    }
    await sourceIntact();
  });

  it('reports a case whose storage folder is gone as a finding of the check', async () => {
    const t = join(root, 'no-storage');
    await importLegacyCase(source, t);
    await rm(join(t, 'ocfl'), { recursive: true });
    const r = await cli(['case', 'check', t]);
    assert.equal(r.code, 1, r.text);
    assert.match(r.text, /storage \(OCFL\): The storage folder is missing: .*ocfl/u);
    assert.doesNotMatch(r.text, /ENOENT|Cannot read/u);
  });

  it('counts a step that went through but reported an error (a lost reply) as done', async () => {
    for (const code of ['EIO', 'EEXIST']) {
      for (const which of ['AKTE.txt', 'case.json', 'ocfl']) {
        const t = await target(`lost-reply-${code}-${which}`, false);
        const s = steps();
        const lie = (real: (a: string, b: string) => Promise<void>) => async (a: string, b: string): Promise<void> => {
          await real(a, b);
          if (basename(b) === which && !b.includes('.ptp-move-')) throw fsError(code);
        };
        await importLegacyCase(source, t, { fs: { ...s.fs, link: lie(s.fs.link), rename: lie(s.fs.rename) } });
        assert.equal(await neverPartWithoutMarker(t), 'whole', `${code} ${which}`);
      }
    }
    // A lost reply and a later failure: the entry is the run's and goes.
    const lastAt = lastPlace();
    const firstRm = stepNames.indexOf('rm', lastAt) + 1;
    const t = await target('lost-reply-then-fail', false);
    const s = steps({ failAt: firstRm, code: 'ENOSPC' });
    const lie = (real: (a: string, b: string) => Promise<void>) => async (a: string, b: string): Promise<void> => {
      await real(a, b);
      if (basename(b) === 'ocfl' && !b.includes('.ptp-move-')) throw fsError('EIO');
    };
    await assert.rejects(importLegacyCase(source, t, { fs: { ...s.fs, rename: lie(s.fs.rename) } }));
    assert.equal(await neverPartWithoutMarker(t), 'none', 'nothing of the run is left, the storage folder neither');
    await sourceIntact();
  });

  it('knows its own entries again where a rename gives them a new number (FAT on Windows), and takes them back', async () => {
    // How many steps such a move takes: files are renamed there, too.
    const counted = steps();
    await importLegacyCase(source, join(root, 'renumbered-whole'), { fs: renumberingFs(counted.fs, true) });
    assert.equal((await checkOcflCase(join(root, 'renumbered-whole'))).ok, true);
    assert.ok(!counted.names.includes('link') && counted.names.filter((x) => x === 'rename').length >= 3, counted.names.join(','));
    for (const deep of [false, true]) {
      for (let i = counted.names.indexOf('rename') + 1; i <= counted.names.length; i += 1) {
        const t = await target(`renumbered-${deep ? 'deep' : 'top'}-${i}`, false);
        const e = await importLegacyCase(source, t, { fs: renumberingFs(steps({ failAt: i, code: 'ENOSPC' }).fs, deep) }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
        assert.equal(e?.reason, 'move-failed', `step ${i}: ${e?.message}`);
        assert.equal(await neverPartWithoutMarker(t), 'none', `step ${i}: no part of the case is left`);
        await targetAsBefore(t, false);
      }
    }
    await sourceIntact();
  });

  it('keeps, where a rename gives new numbers, what someone else put in or put in its place', async () => {
    const at = 'AKTE.txt';
    const inFolder = '0=ocfl_1.1';
    for (const what of ['file-in-folder', 'changed-in-folder', 'replaced-file', 'changed-later'] as const) {
      const t = await target(`renumbered-foreign-${what}`, false);
      const base = steps();
      const fs = renumberingFs(base.fs, true);
      const real = fs.rename;
      const rmStep = fs.rm;
      fs.rename = async (a, b) => {
        await real(a, b);
        if (what === 'file-in-folder' && basename(b) === 'ocfl') await writeFile(join(b, 'user.txt'), 'mine');
        // Changed before the new numbers are recorded.
        if (what === 'changed-in-folder' && basename(b) === 'ocfl') await appendFile(join(b, inFolder), 'note of someone else');
        if (what === 'replaced-file' && basename(b) === at) {
          await rm(b);
          await writeFile(b, 'mine');
        }
      };
      let failed = false;
      fs.rm = async (p, o) => {
        if (failed) return rmStep(p, o);
        failed = true;
        // Everything is placed and recorded anew: a later change shows.
        if (what === 'changed-later') await sameSizeSetBack(join(t, at), `${(await readFile(join(t, at), 'utf8')).slice(0, -1)}X`, true);
        throw fsError('ENOSPC');
      };
      const e = await importLegacyCase(source, t, { fs }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
      assert.equal(e?.reason, 'foreign-left', `${what}: ${e?.message}`);
      assert.deepEqual((await readdir(t)).sort(), ['.incomplete', what.endsWith('in-folder') ? 'ocfl' : at], what);
      if (what === 'changed-in-folder') {
        assert.deepEqual(await readdir(join(t, 'ocfl')), [inFolder]);
        assert.match(await readFile(join(t, 'ocfl', inFolder), 'utf8'), /note of someone else$/u);
      }
      if (what === 'file-in-folder') assert.deepEqual(await readdir(join(t, 'ocfl')), ['user.txt']);
      if (what === 'replaced-file') assert.equal(await readFile(join(t, at), 'utf8'), 'mine');
      if (what === 'changed-later') assert.match(await readFile(join(t, at), 'utf8'), /X$/u);
    }
    await sourceIntact();
  });

  it('takes a new file number only after a rename that left no old name behind', async () => {
    // Someone replaces the placed file with an exact copy (same bytes and
    // change time, another file number): after a link the number must be the
    // old one, and after a rename the old name must be gone.
    for (const how of ['link', 'rename'] as const) {
      const t = await target(`copy-in-place-${how}`, false);
      const place = join(t, 'AKTE.txt');
      const base = steps();
      const copy = async (from: string): Promise<void> => {
        await writeFile(place, await readFile(from));
        const second = Number((await lstat(from, { bigint: true })).mtimeNs / 1_000_000_000n);
        await utimes(place, second, second);
      };
      const fs: MoveFs = {
        ...base.fs,
        link: async (a, b) => {
          if (b !== place) return base.fs.link(a, b);
          if (how === 'rename') throw fsError('EPERM');
          return copy(a);
        },
        rename: async (a, b) => (b === place ? copy(a) : base.fs.rename(a, b)),
        rm: async (p, o) => {
          // The first removal comes after everything is placed.
          if (base.names.includes('rm')) return base.fs.rm(p, o);
          base.names.push('rm');
          throw fsError('ENOSPC');
        },
      };
      const e = await importLegacyCase(source, t, { fs }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
      assert.equal(e?.reason, 'foreign-left', `${how}: ${e?.message}`);
      assert.deepEqual((await readdir(t)).sort(), ['.incomplete', 'AKTE.txt'], `${how}: the copy is not the run's and stays`);
    }
    await sourceIntact();
  });

  it("never takes someone else's entry for its own because the file number looks the same", async () => {
    // The step fails without doing anything while an entry of someone else
    // turns up at the new name. It shares all but one of the marks the run
    // knows its entries by; one difference is enough.
    const marks = ['dev', 'ino', 'size', 'mtimeNs'] as const;
    for (const kind of ['link', 'rename'] as const) {
      // With EEXIST the step even says that the name is taken: still in doubt.
      for (const [code, differs] of (['EIO', 'EEXIST'] as const).flatMap((c) => [...marks, ...(kind === 'rename' ? (['old-name'] as const) : [])].map((d) => [c, d] as const))) {
        const t = await target(`look-alike-${kind}-${code}-${differs}`, false);
        const base = steps();
        const place = join(t, 'AKTE.txt');
        let own: BigIntStats | undefined;
        let there = false;
        const disguise = (path: string, info: BigIntStats): BigIntStats => {
          if (path !== place || own === undefined || !there) return info;
          // A file number one apart beyond 2^53: equal as plain numbers.
          for (const m of marks) info[m] = m === differs ? own[m] + 1n : own[m];
          return info;
        };
        const fails = async (from: string, to: string): Promise<void> => {
          assert.equal(to, place);
          own = await fs.lstat(from);
          await writeFile(place, 'USER FILE');
          there = true;
          throw fsError(code);
        };
        const fs: MoveFs = {
          ...base.fs,
          link: async (a, b) => (basename(b) !== 'AKTE.txt' ? base.fs.link(a, b) : kind === 'link' ? fails(a, b) : Promise.reject(fsError('EPERM'))),
          rename: async (a, b) => (basename(b) === 'AKTE.txt' ? fails(a, b) : base.fs.rename(a, b)),
          lstat: async (p) => {
            const info = await lstat(p, { bigint: true });
            if (basename(p) === 'AKTE.txt' && p !== place) info.ino = (1n << 60n) + 2n;
            return disguise(p, info);
          },
          lstatSync: (p) => disguise(p, lstatSync(p, { bigint: true })),
        };
        const e = await importLegacyCase(source, t, { fs }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
        // It cannot be told whose the file is: it is left alone, and the
        // marker stays.
        assert.equal(e?.reason, 'foreign-left', `${kind}, ${code}, ${differs}: ${e?.message}`);
        assert.equal(await readFile(place, 'utf8'), 'USER FILE', `${kind}, ${code}, ${differs}`);
        assert.deepEqual((await readdir(t)).sort(), ['.incomplete', 'AKTE.txt'], `${kind}, ${code}, ${differs}`);
      }
    }
    await sourceIntact();
  });

  it('keeps the marker whenever it cannot tell that nothing of its own is left', async () => {
    // A rename that went through but reported an error, with one more fault
    // each: together they hide from the run what became of its entry.
    const tryMove = async (name: string, change: (fs: MoveFs, t: string) => MoveFs, renumber = false): Promise<{ t: string; reason: string | undefined; message: string; state: string }> => {
      const t = await target(`unsure-${name}`, false);
      const base = steps();
      const fs = change(renumber ? renumberingFs(base.fs, true) : base.fs, t);
      const e = await importLegacyCase(source, t, { fs }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
      return { t, reason: e?.reason, message: e?.message ?? '', state: await neverPartWithoutMarker(t) };
    };
    const lie = (fs: MoveFs, which: string): MoveFs => ({
      ...fs,
      rename: async (a, b) => {
        await fs.rename(a, b);
        if (basename(b) === which) throw fsError('EIO');
      },
    });
    // The first removal comes after everything is placed.
    const failRm = (fs: MoveFs): MoveFs => {
      let failed = false;
      return {
        ...fs,
        rm: async (p, o) => {
          if (failed) return fs.rm(p, o);
          failed = true;
          throw fsError('ENOSPC');
        },
      };
    };
    // The old name cannot be read: not "taken by someone else". The entry
    // still has its number, so it is taken back.
    const old = await tryMove('old-name', (fs) => {
      const g = lie(fs, 'ocfl');
      return { ...g, lstat: async (p) => (p.includes('.ptp-move-') && basename(p) === 'ocfl' && !(await exists(p)) ? Promise.reject(fsError('EIO')) : g.lstat(p)) };
    });
    assert.equal(old.reason, 'move-failed', old.message);
    assert.equal(old.state, 'none');
    // A new number and an error at once: the entry cannot be recognised.
    for (const which of ['ocfl', 'case.json']) {
      const r = await tryMove(`renumbered-${which}`, (fs) => lie(fs, which), true);
      assert.equal(r.reason, 'foreign-left', r.message);
      assert.ok(r.message.includes(which), r.message);
      assert.equal(r.state, 'marked');
      assert.ok(await exists(join(r.t, which)), 'left in place');
    }
    // The new number could not be recorded: the entry, or a folder in it,
    // or the old name could not be read right after the rename.
    for (const what of ['entry', 'folder', 'old-name'] as const) {
      const r = await tryMove(`record-${what}`, (fs, t) => {
        // A folder that cannot be listed fails the move by itself.
        const g = what === 'folder' ? fs : failRm(fs);
        return {
          ...g,
          lstatSync: (p) => {
            if (what === 'entry' ? p === join(t, 'ocfl') : what === 'old-name' && p.includes('.ptp-move-')) throw fsError('EIO');
            return g.lstatSync(p);
          },
          readdirSync: (p) => {
            if (what === 'folder' && basename(p) === 'ocfl') throw fsError('EIO');
            return g.readdirSync(p);
          },
        };
      }, true);
      assert.equal(r.reason, 'foreign-left', `${what}: ${r.message}`);
      assert.equal(r.state, 'marked', what);
    }
    // The change time is coarser at the new name (exFAT might do that).
    const coarse = await tryMove('coarse', (fs, t) => {
      const g = failRm(fs);
      const seen = (p: string, info: BigIntStats): BigIntStats => {
        if (p === join(t, 'AKTE.txt')) info.mtimeNs -= 1_000_000_000n;
        return info;
      };
      return { ...g, lstat: async (p) => seen(p, await g.lstat(p)), lstatSync: (p) => seen(p, g.lstatSync(p)) };
    }, true);
    assert.equal(coarse.reason, 'foreign-left', coarse.message);
    assert.equal(coarse.state, 'marked');
    // While taking back, an entry cannot be read any more: it may be there.
    const unread = await tryMove('unread', (fs, t) => {
      let back = false;
      const g = failRm(fs);
      return {
        ...g,
        rm: async (p, o) => {
          back = true;
          return g.rm(p, o);
        },
        lstat: async (p) => (back && p === join(t, 'case.json') ? Promise.reject(fsError('EIO')) : g.lstat(p)),
      };
    });
    assert.equal(unread.reason, 'foreign-left', unread.message);
    assert.match(unread.message, /case\.json/u);
    assert.deepEqual((await readdir(unread.t)).sort(), ['.incomplete', 'case.json']);
    await sourceIntact();
  });

  it('never moves onto a name it cannot read', async () => {
    const t = await target('unreadable-name', false);
    const s = steps();
    let asked = 0;
    const fs: MoveFs = {
      ...s.fs,
      lstat: async (p) => {
        if (p !== join(t, 'ocfl')) return s.fs.lstat(p);
        asked += 1;
        if (asked > 1) return s.fs.lstat(p);
        // An empty folder of someone else, which a rename would replace.
        await mkdir(p);
        throw fsError('EIO');
      },
    };
    const e = await importLegacyCase(source, t, { fs }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
    assert.equal(e?.reason, 'foreign-left', e?.message);
    assert.deepEqual((await readdir(t)).sort(), ['.incomplete', 'ocfl']);
    assert.deepEqual(await readdir(join(t, 'ocfl')), [], 'the other folder stays, empty as it was');
    await sourceIntact();
  });

  it('keeps an entry of another kind, or with a number one apart, in place of a placed folder', async () => {
    for (const what of ['file', 'number'] as const) {
      const t = await target(`other-kind-${what}`, false);
      const place = join(t, 'ocfl');
      const base = steps();
      let own: BigIntStats | undefined;
      let swapped = false;
      // Beyond 2^53, so numbers one apart look alike as plain numbers.
      const big = (p: string, info: BigIntStats): BigIntStats => {
        if (basename(p) !== 'ocfl') return info;
        info.ino = (1n << 60n) + (swapped && what === 'number' && p === place ? 1n : 0n);
        if (swapped && p === place && own !== undefined) info.dev = own.dev;
        return info;
      };
      const fs: MoveFs = {
        ...base.fs,
        lstat: async (p) => big(p, await base.fs.lstat(p)),
        lstatSync: (p) => big(p, base.fs.lstatSync(p)),
        rm: async (p, o) => {
          if (swapped) return base.fs.rm(p, o);
          own = await lstat(place, { bigint: true });
          await rm(place, { recursive: true });
          if (what === 'file') await writeFile(place, 'USER FILE');
          else await mkdir(place);
          swapped = true;
          throw fsError('ENOSPC');
        },
      };
      const e = await importLegacyCase(source, t, { fs }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
      assert.equal(e?.reason, 'foreign-left', `${what}: ${e?.message}`);
      assert.deepEqual((await readdir(t)).sort(), ['.incomplete', 'ocfl'], what);
      assert.equal((await lstat(place)).isFile(), what === 'file', what);
    }
    await sourceIntact();
  });

  it('has done every step that changes the target when the call returns, so no signal finds one half done', async () => {
    const dir = await mkdtemp(join(root, 'sync-steps-'));
    const at = (n: string): string => join(dir, n);
    const now = (n: string): boolean => lstatSync(at(n), { throwIfNoEntry: false }) !== undefined;
    // Not awaited before looking: a step still running would not show yet.
    // A step handed to the system's worker threads may be done by chance
    // when it is looked at, but it still counts as a running request then.
    const running = (): number => process.getActiveResourcesInfo().filter((r) => r.startsWith('FSReq')).length;
    const idle = running();
    const waits: Promise<unknown>[] = [NODE_MOVE_FS.mkdir(at('d'), {})];
    assert.ok(now('d'), 'mkdir');
    waits.push(NODE_MOVE_FS.writeFile(at('f'), 'x', { flag: 'wx', mode: 0o644 }));
    assert.ok(now('f'), 'writeFile');
    waits.push(NODE_MOVE_FS.link(at('f'), at('g')));
    assert.ok(now('g'), 'link');
    waits.push(NODE_MOVE_FS.rename(at('g'), at('h')));
    assert.ok(now('h') && !now('g'), 'rename');
    waits.push(NODE_MOVE_FS.unlink(at('h')));
    assert.ok(!now('h'), 'unlink');
    waits.push(NODE_MOVE_FS.rmdir(at('d')));
    assert.ok(!now('d'), 'rmdir');
    waits.push(NODE_MOVE_FS.rm(at('f'), { force: true }));
    assert.ok(!now('f'), 'rm');
    assert.equal(running(), idle, 'no step was handed to a worker thread');
    await Promise.all(waits);
  });

  it('never moves onto a name that turns up right before the move (a folder, or a file without hard links)', async () => {
    // A foreign empty folder at "ocfl", or a file at "case.json", appears
    // just as the name is checked; it must not be replaced.
    for (const [which, noLinks] of [['ocfl', false], ['case.json', true]] as const) {
      const t = await target(`turns-up-${which}`, false);
      const s = steps();
      let seen = 0;
      const fs: MoveFs = {
        ...s.fs,
        ...(noLinks ? { link: async () => Promise.reject(fsError('EPERM')) } : {}),
        lstat: async (p) => {
          if (p === join(t, which)) {
            seen += 1;
            // The first look at the name (for a file: the one after the
            // failed link) finds it free; the foreign entry turns up then.
            if (seen === (noLinks ? 2 : 1)) {
              if (which === 'ocfl') await mkdir(p);
              else await writeFile(p, 'USER FILE');
            }
          }
          return lstat(p, { bigint: true });
        },
      };
      await assert.rejects(importLegacyCase(source, t, { fs }), (e: unknown) => (e as { reason?: string }).reason === 'exists', which);
      if (which === 'ocfl') assert.deepEqual(await readdir(join(t, 'ocfl')), [], 'the foreign folder stays, empty as it was');
      else assert.equal(await readFile(join(t, which), 'utf8'), 'USER FILE');
      assert.deepEqual(await readdir(t), [which]);
    }
    await sourceIntact();
  });

  it('keeps a file someone put in place of the entry being placed when the move fails', async () => {
    // The link went through, then removing the old name fails; meanwhile
    // someone replaced the new name with a file of their own.
    const t = await target('replaced-moving', false);
    const s = steps();
    const fs: MoveFs = {
      ...s.fs,
      unlink: async (p) => {
        if (basename(p) === 'AKTE.txt' && p.includes('.ptp-move-')) {
          await rm(join(t, 'AKTE.txt'));
          await writeFile(join(t, 'AKTE.txt'), 'USER FILE');
          throw fsError('EIO');
        }
        return s.fs.unlink(p);
      },
    };
    const e = await importLegacyCase(source, t, { fs }).then(() => undefined, (x: unknown) => x as Error & { reason?: string });
    assert.equal(e?.reason, 'foreign-left', e?.message);
    assert.equal(await readFile(join(t, 'AKTE.txt'), 'utf8'), 'USER FILE');
    assert.deepEqual((await readdir(t)).sort(), ['.incomplete', 'AKTE.txt']);
    await sourceIntact();
  });

  it('names the target when a step fails without saying where', async () => {
    const t = await target('no-path', false);
    const s = steps({ failAt: lastPlace(), code: 'ENOSPC' });
    await assert.rejects(importLegacyCase(source, t, { fs: s.fs }), (e: unknown) => (e as { reason?: string }).reason === 'move-failed' && (e as Error).message.startsWith(`${t} (ENOSPC)`));
  });

  it('does not take a folder another process made meanwhile for its own, nor anything above it', async () => {
    const levels = ['race-top', 'a', 'b'];
    // Another process makes the folder at one level right before the run
    // would: from that level up everything stays, below it all is removed.
    for (const at of [0, 1, 2]) {
      const top = await mkdtemp(join(root, 'race-parent-'));
      // The marker cannot be written, so the claim takes its folders back.
      const s = steps();
      const real = s.fs.mkdir;
      let made = 0;
      const fs: MoveFs = {
        ...s.fs,
        mkdir: async (p, o) => {
          if (made === at) await mkdir(p);
          made += 1;
          return real(p, o);
        },
        writeFile: async () => {
          throw fsError('ENOSPC');
        },
      };
      await assert.rejects(importLegacyCase(source, join(top, ...levels), { fs }), (e: unknown) => (e as { reason?: string }).reason === 'move-failed');
      const foreign = join(top, ...levels.slice(0, at + 1));
      assert.deepEqual(await readdir(foreign), [], `level ${at}: the other process's folder stays, the folders the run made in it are gone`);
    }
  });

  it('lets exactly one of two runs started at the same time write the target', async () => {
    const t = join(root, 'race');
    const results = await Promise.allSettled([importLegacyCase(source, t), importLegacyCase(source, t)]);
    assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1, JSON.stringify(results.map((r) => r.status)));
    assert.equal(await neverPartWithoutMarker(t), 'whole');
    await sourceIntact();
  });
});

/** Starts the child, waits until it stops at a step, sends a signal; exit code (test helper). */
async function stopChild(t: string, at: number, signal: NodeJS.Signals, failSyncAt?: number): Promise<number | null> {
  const child = spawn(process.execPath, [CHILD, source, t, String(at), ...(failSyncAt === undefined ? [] : [String(failSyncAt)])], { stdio: ['ignore', 'pipe', 'pipe'] });
  return stopAndWait(child, `step ${at}`, signal).then((r) => r.code);
}

/** Like stopChild, but the step is done on disk before the child holds; exit code and error text (test helper). */
async function stopChildAfter(t: string, at: number, signal: NodeJS.Signals, onHold?: () => Promise<void>): Promise<{ code: number | null; err: string }> {
  const child = spawn(process.execPath, [CHILD, source, t, String(at), '0', 'after'], { stdio: ['ignore', 'pipe', 'pipe'] });
  return stopAndWait(child, `step ${at} (done)`, signal, onHold);
}

/** Waits until a child says "at …", sends a signal and waits for its end, within a time limit (test helper). */
async function stopAndWait(child: ReturnType<typeof spawn>, at: string, signal: NodeJS.Signals, onHold?: () => Promise<void>): Promise<{ code: number | null; out: string; err: string }> {
  let out = '';
  let err = '';
  child.stderr?.on('data', (d: Buffer) => {
    err += d.toString();
  });
  const ended = new Promise<number | null>((resolve) => child.on('exit', (code) => resolve(code)));
  let timer: NodeJS.Timeout | undefined;
  const limit = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`the child did not end within ${CHILD_LIMIT_MS} ms (at ${at}): ${err}`));
    }, CHILD_LIMIT_MS);
  });
  try {
    await Promise.race([
      limit,
      new Promise<void>((resolve, reject) => {
        child.stdout?.on('data', (d: Buffer) => {
          out += d.toString();
          if (out.includes('at ')) resolve();
          if (out.includes('done')) reject(new Error(`the child finished without stopping at ${at}: ${out} ${err}`));
        });
        child.on('exit', () => reject(new Error(`the child ended early: ${err}`)));
      }),
    ]);
    // A hook that fails ends the child at once, so the test fails instead
    // of waiting for a child that holds for good.
    await onHold?.().catch((error: unknown) => {
      child.kill('SIGKILL');
      throw error;
    });
    child.kill(signal);
    const code = await Promise.race([limit, ended]);
    return { code, out, err };
  } finally {
    clearTimeout(timer);
  }
}

describe('a move that is stopped', () => {
  // Windows has no catchable stop signals: kill() ends a child at once,
  // which the hard-stop test below covers on every system.
  it('takes everything back on Ctrl+C and on a terminate signal, at any point of the move', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    const points = [firstPlace(), lastPlace(), stepCount, 3];
    for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]] as const) {
      for (const at of points) {
        for (const userMade of [false, true]) {
          const t = await target(`signal-${signal}-${at}-${userMade ? 'user' : 'new'}`, userMade);
          assert.equal(await stopChild(t, stepIn(at, userMade), signal), code, `${signal} at step ${at}`);
          await targetAsBefore(t, userMade);
        }
      }
    }
    await sourceIntact();
  });

  it('keeps the marker when one step of taking back on a signal fails', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    // Steps on a signal at the last move: the working folder, each placed
    // entry, the marker, the folder made.
    for (let k = 1; k <= 6; k += 1) {
      const t = await target(`sync-back-${k}`, false);
      const child = spawn(process.execPath, [CHILD, source, t, String(lastPlace()), String(k)], { stdio: ['ignore', 'pipe', 'pipe'] });
      const r = await stopAndWait(child, `step ${lastPlace()}, failing removal ${k}`, 'SIGINT');
      assert.equal(r.code, 130, `take-back step ${k}`);
      // Whenever the marker stays, the user is told so.
      if ((await neverPartWithoutMarker(t)) === 'marked') assert.match(r.err, /^incomplete /mu, `take-back step ${k}: ${r.err}`);
    }
    await sourceIntact();
  });

  it('takes back an entry whose move went through just before the signal, at every placing step', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    assert.ok(places().length >= 3);
    for (const at of places()) {
      for (const userMade of [false, true]) {
        const t = await target(`signal-done-${at}-${userMade ? 'user' : 'new'}`, userMade);
        const r = await stopChildAfter(t, stepIn(at, userMade), 'SIGINT');
        assert.equal(r.code, 130, `step ${at}: ${r.err}`);
        // Never part of a case without its marker; nothing is left.
        await targetAsBefore(t, userMade);
        assert.doesNotMatch(r.err, /left in/u, `step ${at}: nothing of someone else to name`);
      }
    }
    // Nothing blocks a new run into the same folder.
    await importLegacyCase(source, join(root, `signal-done-${lastPlace()}-new`));
    assert.equal((await checkOcflCase(join(root, `signal-done-${lastPlace()}-new`))).ok, true);
    await sourceIntact();
  });

  it('on a signal, keeps and names what someone else put into a placed folder or changed', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    const t = await target('signal-foreign', false);
    let akte = '';
    const r = await stopChildAfter(t, lastPlace(), 'SIGINT', async () => {
      // Everything is placed now: a file of someone else goes into the
      // storage folder, and the read-me is changed at the same size with
      // its change time set back (only the status change time shows it).
      await writeFile(join(t, 'ocfl', 'user.txt'), 'mine');
      const file = join(t, 'AKTE.txt');
      const text = await readFile(file, 'utf8');
      akte = `${text.slice(0, -1)}X`;
      await sameSizeSetBack(file, akte, true);
    });
    assert.equal(r.code, 130, r.err);
    assert.equal(await readFile(join(t, 'ocfl', 'user.txt'), 'utf8'), 'mine', 'the other file stays');
    assert.deepEqual(await readdir(join(t, 'ocfl')), ['user.txt'], 'what the run made in the folder is gone, the folder with the other file stays');
    assert.equal(await readFile(join(t, 'AKTE.txt'), 'utf8'), akte, 'the changed file stays byte for byte');
    assert.deepEqual((await readdir(t)).sort(), ['.incomplete', 'AKTE.txt', 'ocfl'], 'everything else the run made is gone, the marker stays');
    assert.match(r.err, /left in .*AKTE\.txt/u, 'the entries left are named');
    assert.match(r.err, /ocfl\/user\.txt/u);
    assert.doesNotMatch(r.err, /^incomplete /mu, 'no step of taking back failed');
    await sourceIntact();
  });

  it('takes back, on a signal, entries that got a new number when they were renamed', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    const t = await target('signal-renumbered', false);
    // Held at the first removal: everything is placed.
    const child = spawn(process.execPath, [CHILD, source, t, 'rm', '0', 'renumber'], { stdio: ['ignore', 'pipe', 'pipe'] });
    const r = await stopAndWait(child, 'rm (new numbers)', 'SIGINT');
    assert.equal(r.code, 130, r.err);
    assert.equal(r.err, '', 'nothing is taken for an entry of someone else');
    await targetAsBefore(t, false);
    await sourceIntact();
  });

  it('keeps the marker on a signal when a placed entry cannot be read any more', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    const t = await target('signal-unread', false);
    const child = spawn(process.execPath, [CHILD, source, t, 'rm', '0', 'unread'], { stdio: ['ignore', 'pipe', 'pipe'] });
    const r = await stopAndWait(child, 'rm (unreadable entry)', 'SIGINT');
    assert.equal(r.code, 130, r.err);
    assert.deepEqual((await readdir(t)).sort(), ['.incomplete', 'case.json']);
    assert.match(r.err, /left in .*case\.json/u);
    assert.doesNotMatch(r.err, /^incomplete /mu, 'no step of taking back failed');
    await sourceIntact();
  });

  it('on a signal, keeps the marker for an entry a failed move may have left, and says nothing false about it', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    // Held where taking back starts: the move of the entry has just failed.
    for (const [fault, entry] of [['cut', 'ocfl'], ['relink', 'case.json']] as const) {
      const t = await target(`signal-${fault}`, false);
      const r = await stopAndWait(spawn(process.execPath, [CHILD, source, t, 'rm', '0', fault], { stdio: ['ignore', 'pipe', 'pipe'] }), fault, 'SIGINT');
      assert.equal(r.code, 130, r.err);
      assert.deepEqual((await readdir(t)).sort(), ['.incomplete', entry].sort(), fault);
      assert.match(r.err, new RegExp(`^left in .*${entry.replace('.', '\\.')}`, 'mu'));
      assert.doesNotMatch(r.err, /^unmarked /mu);
    }
    // The marker is gone, only the reply was lost: all is taken back.
    const t = await target('signal-lostmark', false);
    const r = await stopAndWait(spawn(process.execPath, [CHILD, source, t, 'rm', '0', 'lostmark'], { stdio: ['ignore', 'pipe', 'pipe'] }), 'lostmark', 'SIGINT');
    assert.equal(r.code, 130, r.err);
    assert.equal(r.err, '');
    await targetAsBefore(t, false);
    await sourceIntact();
  });

  it('on a signal, makes a missing marker anew, or says that it could not', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    for (const fault of ['watch', 'nomark'] as const) {
      // 0: a file of someone else is left; 2: removing a placed entry fails.
      for (const k of [0, 2]) {
        const lang = k === 0 ? 'de' : 'en';
        const t = await target(`signal-${fault}-${k}`, false);
        const child = spawn(process.execPath, [OPEN_CHILD, `move:rm:${k}:${fault}`, 'case', 'migrate', source, t, '--lang', lang, '--no-timestamp', '--no-device'], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
        const r = await stopAndWait(child, `${fault}, failing removal ${k}`, 'SIGINT', async () => {
          await rm(join(t, '.incomplete'));
          if (k === 0) await writeFile(join(t, 'ocfl', 'user.txt'), 'mine');
        });
        assert.equal(r.code, 130, r.err);
        const left = k === 0 ? ['ocfl/user.txt'] : [];
        const m = cliMessages(lang);
        assert.equal(r.err.trim(), fault === 'nomark' ? m.caseStopUnmarked(t, left) : k === 0 ? m.caseStopLeft(t, left) : m.caseStopIncomplete(t));
        assert.equal(await exists(join(t, '.incomplete')), fault === 'watch');
        assert.doesNotMatch(m.caseStopUnmarked(t, left), /\.incomplete (bleibt|stays)/u);
      }
    }
    assert.match(cliMessages('de').caseStopUnmarked('/t', ['a']), /^Abgebrochen\. .* Die Markierung \.incomplete fehlt und ließ sich nicht neu anlegen: \/t \(a\)\. .* entschlüsselte/u);
    assert.match(cliMessages('en').caseStopUnmarked('/t', []), /^Stopped\. .* the marker \.incomplete is missing and could not be made again: \/t\. .* decrypted/u);
    await sourceIntact();
  });

  it('on a signal, says that the marker could not be checked when the target cannot be read', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : NO_LOCKING }, async () => {
    for (const lang of ['de', 'en'] as const) {
      const t = await target(`signal-locked-${lang}`, false);
      const child = spawn(process.execPath, [OPEN_CHILD, 'move:rm', 'case', 'migrate', source, t, '--lang', lang, '--no-timestamp', '--no-device'], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
      let r: Awaited<ReturnType<typeof stopAndWait>>;
      try {
        r = await stopAndWait(child, 'locked target', 'SIGINT', () => chmod(t, 0));
      } finally {
        await chmod(t, 0o755);
      }
      assert.equal(r.code, 130, r.err);
      assert.equal(r.err.trim(), cliMessages(lang).caseStopMarkerUnknown(t, []));
      assert.equal(await neverPartWithoutMarker(t), 'marked');
    }
    assert.match(cliMessages('de').caseStopMarkerUnknown('/t', ['a']), /^Abgebrochen\. .* konnte nicht geprüft werden: \/t \(a\)\. .* entschlüsselte/u);
    assert.match(cliMessages('en').caseStopMarkerUnknown('/t', []), /^Stopped\. .* could not be checked .*: \/t\. .* decrypted/u);
    await sourceIntact();
  });

  it('on a signal, names what stays, too, when the target cannot be read any more while it takes back', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : NO_LOCKING }, async () => {
    for (const lang of ['de', 'en'] as const) {
      const t = await target(`signal-late-${lang}`, false);
      const child = spawn(process.execPath, [OPEN_CHILD, 'move:rm:0:locklate', 'case', 'migrate', source, t, '--lang', lang, '--no-timestamp', '--no-device'], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
      const r = await stopAndWait(child, 'target locked late', 'SIGINT').finally(() => chmod(t, 0o755));
      assert.equal(r.code, 130, r.err);
      const named = await leftNamed(t, r.err, `${t} (`, ')');
      assert.equal(r.err.trim(), cliMessages(lang).caseStopMarkerUnknown(t, named));
      assert.equal(await neverPartWithoutMarker(t), 'marked');
    }
    await sourceIntact();
  });

  it('on a signal, makes a marker anew that goes missing while it takes back', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    // 0: a file of someone else is left; 2: removing a placed entry fails.
    for (const k of [0, 2]) {
      const lang = k === 0 ? 'de' : 'en';
      const t = await target(`signal-gone-late-${k}`, false);
      const child = spawn(process.execPath, [OPEN_CHILD, `move:rm:${k}:gonelate`, 'case', 'migrate', source, t, '--lang', lang, '--no-timestamp', '--no-device'], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
      let made = 0n;
      const r = await stopAndWait(child, `marker gone late, failing removal ${k}`, 'SIGINT', async () => {
        made = (await lstat(join(t, '.incomplete'), { bigint: true })).ctimeNs;
        if (k === 0) await writeFile(join(t, 'ocfl', 'user.txt'), 'mine');
      });
      assert.equal(r.code, 130, r.err);
      const m = cliMessages(lang);
      assert.equal(r.err.trim(), k === 0 ? m.caseStopLeft(t, ['ocfl/user.txt']) : m.caseStopIncomplete(t));
      assert.equal(await neverPartWithoutMarker(t), 'marked', 'the message says that the marker stays, so it is there');
      assert.notEqual((await lstat(join(t, '.incomplete'), { bigint: true })).ctimeNs, made, 'a new file, so the marker really was gone in between');
    }
    await sourceIntact();
  });

  it('on a signal, says that the marker could not be checked when the target cannot be read right after the first look', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : NO_LOCKING }, async () => {
    const t = await target('signal-early', false);
    const child = spawn(process.execPath, [OPEN_CHILD, 'move:rm:0:lockearly', 'case', 'migrate', source, t, '--lang', 'en', '--no-timestamp', '--no-device'], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    const r = await stopAndWait(child, 'target locked early', 'SIGINT').finally(() => chmod(t, 0o755));
    assert.equal(r.code, 130, r.err);
    assert.equal(r.err.trim(), cliMessages('en').caseStopMarkerUnknown(t, []));
    assert.equal(await neverPartWithoutMarker(t), 'marked');
    await sourceIntact();
  });

  it('on a signal, says both when a step of taking back fails after an entry was left: not finished, and what stays', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    for (const lang of ['de', 'en'] as const) {
      const t = await target(`signal-both-${lang}`, false);
      const child = spawn(process.execPath, [OPEN_CHILD, 'move:rm:0:leftstuck', 'case', 'migrate', source, t, '--lang', lang, '--no-timestamp', '--no-device'], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
      const r = await stopAndWait(child, 'entry left, then a failing removal', 'SIGINT');
      assert.equal(r.code, 130, r.err);
      // Which file was placed first, and so changed, is up to the file system.
      const changed: string[] = [];
      for (const name of ['AKTE.txt', 'case.json']) if ((await readFile(join(t, name), 'utf8')).endsWith(CHANGED)) changed.push(name);
      assert.equal(changed.length, 1, changed.join(', '));
      const m = cliMessages(lang);
      assert.equal(r.err.trim(), `${m.caseStopIncomplete(t)}\n${m.caseStopLeft(t, changed)}`);
      assert.equal(await neverPartWithoutMarker(t), 'marked');
    }
    await sourceIntact();
  });

  it('takes the claim back when stopped while it clears a working folder left by a killed run', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    const t = await target('claim-window', true);
    const left = join(t, '.ptp-move-00000000-0000-4000-8000-000000000000');
    await mkdir(left);
    await writeFile(join(left, '.incomplete'), '');
    // Held at the first removal: the claim's marker exists, the claim has
    // not returned yet.
    const child = spawn(process.execPath, [CHILD, source, t, 'rm'], { stdio: ['ignore', 'pipe', 'pipe'] });
    const r = await stopAndWait(child, 'rm', 'SIGINT');
    assert.equal(r.code, 130, r.err);
    assert.deepEqual((await readdir(t)).sort(), ['.DS_Store', basename(left)], 'the marker is gone; the old working folder stays');
    // A new run goes through and clears the old working folder.
    await importLegacyCase(source, t);
    assert.equal(await neverPartWithoutMarker(t), 'whole');
  });

  it('on a signal, keeps a file someone put in place of the entry being placed', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    for (const at of places()) {
      const t = await target(`signal-replaced-${at}`, false);
      let name = '';
      const r = await stopChildAfter(t, at, 'SIGINT', async () => {
        // The entry just placed is replaced by a file of someone else.
        const entries = (await readdir(t)).filter((n) => n !== '.incomplete' && !n.startsWith('.ptp-move-'));
        const placedNow = await Promise.all(entries.map(async (n) => [n, (await lstat(join(t, n))).ctimeMs] as const));
        name = placedNow.sort((a, b) => b[1] - a[1])[0]?.[0] ?? '';
        await rm(join(t, name), { recursive: true });
        await writeFile(join(t, name), 'USER FILE');
      });
      assert.equal(r.code, 130, r.err);
      assert.equal(await readFile(join(t, name), 'utf8'), 'USER FILE', `step ${at}: ${name} stays`);
      assert.deepEqual((await readdir(t)).sort(), ['.incomplete', name].sort(), `step ${at}`);
      assert.match(r.err, new RegExp(`left in .*${name.replace('.', '\\.')}`, 'u'));
    }
    await sourceIntact();
  });

  it('keeps the marker after a kill; every command refuses, a new folder works', async () => {
    const t = await target('killed', false);
    assert.equal(await stopChild(t, lastPlace(), 'SIGKILL'), null);
    // Nothing can run on a kill: the marker stays, and the working folder.
    assert.equal(await neverPartWithoutMarker(t), 'marked');
    assert.ok((await readdir(t)).some((n) => n.startsWith('.ptp-move-')));
    const again = await importLegacyCase(source, t).then(() => undefined, (e: unknown) => e as { reason?: string });
    assert.equal(again?.reason, 'incomplete', 'the same folder is refused, not taken over: another run might still be at work');
    assert.notEqual((await cli(['case', 'check', t])).code, 0);
    assert.match((await cli(['case', 'migrate', source, t])).text, /marked as unfinished/u);
    await importLegacyCase(source, join(root, 'after-kill'));
    assert.equal((await checkOcflCase(join(root, 'after-kill'))).ok, true);
    await sourceIntact();
  });
});

describe('an opening into a target that cannot take the copy', () => {
  it('claims the target before it records: refused targets record nothing and keep no plain text', async () => {
    const lockedCase = async (name: string): Promise<string> => {
      const plain = join(root, `${name}-plain`);
      assert.equal((await cli(['case', 'init', plain, '--signing-passphrase', 'env:SP'])).code, 0);
      const locked = join(root, name);
      assert.equal((await cli(['case', 'encrypt', plain, locked, '--passphrase', 'env:PP'])).code, 0);
      return locked;
    };
    const locked = await lockedCase('locked');
    const other = await lockedCase('locked-2');
    // Events in the seal (the openings among them), not its locked lines.
    const events = async (dir: string): Promise<number> => (await readFile(join(dir, 'seal.jsonl'), 'utf8')).split('\n').filter((l) => l !== '' && (JSON.parse(l) as { action?: string }).action === 'event').length;
    const before = await events(locked);
    const temp = join(root, 'tmp');
    await mkdir(temp);
    const oldTmp = process.env.TMPDIR;
    process.env.TMPDIR = temp;
    const readOnlyParent = join(root, 'read-only');
    await mkdir(readOnlyParent);
    const readOnlyTarget = join(root, 'read-only-target');
    await mkdir(readOnlyTarget);
    const taken = join(root, 'taken');
    await mkdir(taken);
    await writeFile(join(taken, '.incomplete'), '');
    await chmod(readOnlyParent, 0o555);
    await chmod(readOnlyTarget, 0o555);
    try {
      // A folder that cannot be made, a folder that cannot be written, a
      // folder another run holds, and a wrong passphrase.
      // chmod does not make a folder read-only on Windows; there only the
      // folder another run holds is tried (the failed claim is covered by
      // the injected errors in the move tests).
      const readOnly = process.platform === 'win32' ? [] : ([[join(readOnlyParent, 'copy'), /could not|failed/u], [readOnlyTarget, /failed/u]] as const);
      for (const [target, why] of [...readOnly, [taken, /marked as unfinished/u] as const]) {
        const r = await cli(['case', 'open', locked, target, '--passphrase', 'env:PP']);
        assert.notEqual(r.code, 0, target);
        assert.match(r.text, why, r.text);
        assert.doesNotMatch(r.text, /not empty/u, 'not reported as a used folder');
      }
      const wrong = join(root, 'wrong-key');
      env.WRONG = 'falsch falsch falsch falsch falsch falsch';
      assert.notEqual((await cli(['case', 'open', locked, wrong, '--passphrase', 'env:WRONG'])).code, 0);
      assert.equal(await exists(wrong), false, 'a target made for a refused opening is given back');
      assert.equal(await events(locked), before, 'no opening was recorded');
      assert.deepEqual(await readdir(readOnlyParent), []);
      assert.deepEqual(await readdir(readOnlyTarget), []);
      assert.deepEqual(await readdir(taken), ['.incomplete'], "the other run's marker stays");
      assert.deepEqual(await readdir(temp), [], 'no plain text left in the temporary folder');
      // Two openings of two cases into one new target: one copy, and only
      // its case records an opening.
      const both = join(root, 'both');
      const otherBefore = await events(other);
      const results = await Promise.all([cli(['case', 'open', locked, both, '--passphrase', 'env:PP']), cli(['case', 'open', other, both, '--passphrase', 'env:PP'])]);
      assert.equal(results.filter((r) => r.code === 0).length, 1, results.map((r) => r.text).join('\n'));
      assert.equal((await events(locked)) - before + ((await events(other)) - otherBefore), 1, 'exactly one opening recorded');
      assert.equal((await checkOcflCase(both)).ok, true);
      assert.deepEqual(await readdir(temp), []);
    } finally {
      if (oldTmp === undefined) delete process.env.TMPDIR;
      else process.env.TMPDIR = oldTmp;
      await chmod(readOnlyParent, 0o755);
      await chmod(readOnlyTarget, 0o755);
    }
  });
});

/** Fixed words of the message that taking back did not finish, so a wrong language shows. */
const STUCK = {
  de: /^Abgebrochen\. Das Zurücknehmen ist nicht ganz gelungen; die Markierung \.incomplete bleibt, .* Dort können Inhalte der Akte .* entschlüsselte\.$/mu,
  en: /^Stopped\. Taking back did not fully work; the marker \.incomplete stays, .* Contents of the case .* decrypted\.$/mu,
} as const;

describe('an opening that is stopped', () => {
  it('takes the claim back, gives the case lock free and says whether the opening was recorded', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    const plain = join(root, 'stop-plain');
    assert.equal((await cli(['case', 'init', plain, '--signing-passphrase', 'env:SP'])).code, 0);
    const locked = join(root, 'stop-locked');
    assert.equal((await cli(['case', 'encrypt', plain, locked, '--passphrase', 'env:PP'])).code, 0);
    const events = async (): Promise<number> => (await readFile(join(locked, 'seal.jsonl'), 'utf8')).split('\n').filter((l) => l !== '' && (JSON.parse(l) as { action?: string }).action === 'event').length;
    for (const point of ['open-claimed', 'open-recorded'] as const) {
      const before = await events();
      const t = join(root, `stopped-${point}`);
      const child = spawn(process.execPath, [OPEN_CHILD, point, 'case', 'open', locked, t, '--passphrase', 'env:PP', '--lang', 'en', '--no-timestamp', '--no-device'], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
      const r = await stopAndWait(child, point, 'SIGINT');
      assert.equal(r.code, 130, `${point}: ${r.err}`);
      assert.equal(await exists(t), false, `${point}: the target made for the copy is gone, marker included`);
      assert.equal(await exists(join(locked, '.lock')), false, `${point}: the case lock is free`);
      if (point === 'open-claimed') {
        assert.equal(await events(), before, 'nothing was recorded');
        assert.doesNotMatch(r.err, /in the log/u);
      } else {
        assert.equal(await events(), before + 1, 'the opening is recorded');
        assert.match(r.err, /The opening is now in the log/u, 'the user is told so');
        assert.match(r.err, /Stopped\. The open copy was not made/u);
        assert.doesNotMatch(r.err, /reason below/u, 'no reason is promised that never follows');
      }
      // Nothing blocks a new try.
      assert.equal((await cli(['case', 'open', locked, t, '--passphrase', 'env:PP'])).code, 0, point);
      assert.equal((await checkOcflCase(t)).ok, true);
    }
  });

  it('names, on a stop signal, what someone else put into the target of an opening, and keeps it', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    const plain = join(root, 'stop-left-plain');
    assert.equal((await cli(['case', 'init', plain])).code, 0);
    const locked = join(root, 'stop-left-locked');
    assert.equal((await cli(['case', 'encrypt', plain, locked, '--passphrase', 'env:PP'])).code, 0);
    for (const lang of ['en', 'de'] as const) {
      const t = join(root, `stop-left-${lang}`);
      // Held before the working folder goes: everything is placed.
      const child = spawn(process.execPath, [OPEN_CHILD, 'move:rm', 'case', 'open', locked, t, '--passphrase', 'env:PP', '--lang', lang, '--no-timestamp', '--no-device'], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
      const r = await stopAndWait(child, 'move rm', 'SIGINT', async () => {
        await writeFile(join(t, 'ocfl', 'user.txt'), 'mine');
      });
      assert.equal(r.code, 130, r.err);
      assert.equal(await readFile(join(t, 'ocfl', 'user.txt'), 'utf8'), 'mine', 'the other file stays');
      assert.deepEqual((await readdir(t)).sort(), ['.incomplete', 'ocfl'], 'everything the run made is gone, the marker stays');
      const said = lang === 'en' ? /^Stopped\. For these entries in .* so they stay where they are: ocfl\/user\.txt\. Contents of the case .* decrypted\. The marker \.incomplete stays/mu : /^Abgebrochen\. Bei diesen Einträgen in .* bleiben deshalb liegen: ocfl\/user\.txt\. Dort können Inhalte der Akte .* entschlüsselte\. Die Markierung \.incomplete bleibt/mu;
      assert.match(r.err, said, r.err);
    }
  });

  it('names, on a stop signal of case migrate, what someone else put into the target, and keeps it', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    const t = join(root, 'stop-left-migrate');
    const child = spawn(process.execPath, [OPEN_CHILD, 'move:rm', 'case', 'migrate', source, t, '--lang', 'en', '--no-timestamp', '--no-device'], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    const r = await stopAndWait(child, 'move rm', 'SIGINT', async () => {
      await writeFile(join(t, 'ocfl', 'user.txt'), 'mine');
    });
    assert.equal(r.code, 130, r.err);
    assert.equal(await readFile(join(t, 'ocfl', 'user.txt'), 'utf8'), 'mine');
    assert.match(r.err, /Stopped\. For these entries in .* ocfl\/user\.txt/u, r.err);
    await sourceIntact();
  });

  it('keeps the marker when one step of taking back a stopped opening fails', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    const plain = join(root, 'stop-move-plain');
    assert.equal((await cli(['case', 'init', plain, '--signing-passphrase', 'env:SP'])).code, 0);
    const locked = join(root, 'stop-move-locked');
    assert.equal((await cli(['case', 'encrypt', plain, locked, '--passphrase', 'env:PP'])).code, 0);
    // Stopped at the last move into the target; one synchronous removal
    // of the taking back fails (1: the working folder, 2 and on: entries
    // the run placed, then the marker, then the folder it made).
    const at = lastPlace();
    let marked = 0;
    for (let k = 0; k <= 4; k += 1) {
      const lang = k % 2 === 0 ? 'en' : 'de';
      const t = join(root, `stop-move-${k}`);
      const child = spawn(process.execPath, [OPEN_CHILD, `move:${at}:${k}`, 'case', 'open', locked, t, '--passphrase', 'env:PP', '--lang', lang, '--no-timestamp', '--no-device'], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
      const r = await stopAndWait(child, `move ${at}, failing removal ${k}`, 'SIGINT');
      assert.equal(r.code, 130, r.err);
      assert.match(r.err, lang === 'en' ? /The opening is now in the log/u : /Das Öffnen steht jetzt im Protokoll/u, 'the user is told the opening was recorded');
      const state = await neverPartWithoutMarker(t);
      if (k === 0) assert.equal(state, 'none', 'with nothing failing, everything is taken back');
      // The user is told that the marker stays exactly when it does.
      assert.equal(r.err.includes(cliMessages(lang).caseStopIncomplete(t)), state === 'marked', `removal ${k}: ${r.err}`);
      if (state === 'marked') assert.match(r.err, STUCK[lang], r.err);
      if (state === 'marked') marked += 1;
      assert.equal(await exists(join(locked, '.lock')), false);
    }
    assert.ok(marked >= 2, 'seen in both languages');
  });

  it('gives the claim back when stopped while claiming, and says so if the marker stays', { skip: process.platform === 'win32' ? 'no catchable stop signals on Windows' : false }, async () => {
    const plain = join(root, 'stop-claim-plain');
    assert.equal((await cli(['case', 'init', plain])).code, 0);
    const locked = join(root, 'stop-claim-locked');
    assert.equal((await cli(['case', 'encrypt', plain, locked, '--passphrase', 'env:PP'])).code, 0);
    // "link": the marker was replaced by a link; "locked": the target
    // cannot be read any more. Then nothing false is said about the marker.
    for (const [k, lang, what] of [[0, 'en', ''], [1, 'en', ''], [1, 'de', ''], [1, 'en', 'link'], [0, 'de', 'locked']] as const) {
      if (what === 'locked' && NO_LOCKING !== false) continue;
      const t = await target(`stop-claim-${k}-${lang}-${what}`, false);
      const left = '.ptp-move-00000000-0000-4000-8000-000000000000';
      await mkdir(join(t, left), { recursive: true });
      await writeFile(join(t, left, '.incomplete'), '');
      // Held while the claim clears the old working folder: the marker is
      // written, the claim has not returned yet.
      const child = spawn(process.execPath, [OPEN_CHILD, `move:rm:${k}`, 'case', 'open', locked, t, '--passphrase', 'env:PP', '--lang', lang, '--no-timestamp', '--no-device'], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
      const r = await stopAndWait(child, `claiming, failing removal ${k}`, 'SIGINT', async () => {
        if (what === 'locked') await chmod(t, 0);
        if (what !== 'link') return;
        await rm(join(t, '.incomplete'));
        await symlink(join(root, 'nowhere'), join(t, '.incomplete'));
      }).finally(() => chmod(t, 0o755));
      assert.equal(r.code, 130, r.err);
      if (what !== '') {
        const m = cliMessages(lang);
        assert.equal(r.err.trim(), what === 'link' ? m.caseStopUnmarked(t, []) : m.caseStopMarkerUnknown(t, []));
        assert.equal(await exists(join(t, '.incomplete')), true, 'what is there stays');
        continue;
      }
      assert.deepEqual((await readdir(t)).sort(), k === 0 ? [left] : ['.incomplete', left].sort());
      assert.equal(r.err.trim(), k === 0 ? '' : cliMessages(lang).caseStopIncomplete(t));
      if (k !== 0) assert.match(r.err, STUCK[lang], r.err);
    }
  });
});

