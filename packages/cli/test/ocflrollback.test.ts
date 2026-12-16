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
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmod, lstat, mkdir, mkdtemp, readdir, readFile, rename, rm, rmdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { addToCase, checkCase, initCase } from '../src/case.ts';
import { checkOcflCase, importLegacyCase, readOcflCase, type MoveFs } from '../src/ocflcase.ts';
import { run } from '../src/run.ts';
import { saveBundle } from '../src/writer.ts';

let root = '';
let source = '';
let sourceHash = '';
let env: NodeJS.ProcessEnv = {};
const PP = 'burst swarm slender curve ability various';
const SP = 'signatur-passwort-456';
/** Kinds of error fed in: no permission, disk full, across volumes, busy. */
const CODES = ['EACCES', 'ENOSPC', 'EXDEV', 'EBUSY'] as const;
const CHILD = join(import.meta.dirname, 'fixtures', 'move-child.ts');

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
function steps(plan: { failAt?: number; code?: string; failTakeBack?: boolean; onTakeBack?: () => Promise<void> } = {}): { fs: MoveFs; names: string[] } {
  const names: string[] = [];
  let failed = false;
  let tookBack = false;
  const step = async <T>(name: string, doIt: () => Promise<T>): Promise<T> => {
    names.push(name);
    if (names.length === plan.failAt) {
      failed = true;
      throw fsError(plan.code ?? 'EACCES');
    }
    if (failed && name.startsWith('rm')) {
      if (!tookBack) {
        tookBack = true;
        await plan.onTakeBack?.();
      }
      if (plan.failTakeBack === true) throw fsError('EBUSY');
    }
    return doIt();
  };
  return {
    names,
    fs: {
      mkdir: async (p, o) => step('mkdir', () => mkdir(p, o)),
      writeFile: async (p, d, o) => step('writeFile', () => writeFile(p, d, o)),
      rename: async (a, b) => step('rename', () => rename(a, b)),
      rm: async (p, o) => step('rm', () => rm(p, o)),
      rmdir: async (p) => step('rmdir', () => rmdir(p)),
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

/** Runs the command line; exit code and error text (test helper). */
async function cli(args: string[]): Promise<{ code: number; text: string }> {
  const err: string[] = [];
  const code = await run([...args, '--lang', 'en', '--no-timestamp', '--no-device'], env, { out: () => undefined, err: (t) => err.push(t) });
  return { code, text: err.join('\n') };
}

let stepCount = 0;
let stepNames: string[] = [];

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
    for (const kind of ['mkdir', 'writeFile', 'rename', 'rm']) assert.ok(stepNames.includes(kind), `${kind} in ${stepNames.join(',')}`);
    assert.ok(stepNames.filter((n) => n === 'rename').length >= 2, stepNames.join(','));
  });

  it('for every step and every kind of error, in a new and in a user-made target', async () => {
    let runs = 0;
    for (let i = 1; i <= stepCount; i += 1) {
      for (const code of CODES) {
        for (const userMade of [false, true]) {
          const t = await target(`fail-${i}-${code}-${userMade ? 'user' : 'new'}`, userMade);
          const s = steps({ failAt: i, code });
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
    assert.equal(runs, stepCount * CODES.length * 2);
  });

  it('keeps the marker, refuses every command and says which folder when taking back fails', async () => {
    for (let i = 1; i <= stepCount; i += 1) {
      const t = await target(`stuck-${i}`, i % 2 === 0);
      const s = steps({ failAt: i, failTakeBack: true });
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
    for (const i of [stepNames.indexOf('rename') + 1, stepNames.lastIndexOf('rename') + 1, stepCount]) {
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

  it('lets exactly one of two runs started at the same time write the target', async () => {
    const t = join(root, 'race');
    const results = await Promise.allSettled([importLegacyCase(source, t), importLegacyCase(source, t)]);
    assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1, JSON.stringify(results.map((r) => r.status)));
    assert.equal(await neverPartWithoutMarker(t), 'whole');
    await sourceIntact();
  });
});

/** Starts the child, waits until it stops at a step, sends a signal; exit code (test helper). */
async function stopChild(t: string, at: number, signal: NodeJS.Signals): Promise<number | null> {
  const child = spawn(process.execPath, [CHILD, source, t, String(at)], { stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  let err = '';
  child.stderr.on('data', (d: Buffer) => {
    err += d.toString();
  });
  await new Promise<void>((resolve, reject) => {
    child.stdout.on('data', (d: Buffer) => {
      out += d.toString();
      if (out.includes('at ')) resolve();
      if (out.includes('done')) reject(new Error(`the child finished without stopping at ${at}`));
    });
    child.on('exit', () => reject(new Error(`the child ended early: ${err}`)));
  });
  const ended = new Promise<number | null>((resolve) => child.on('exit', (code) => resolve(code)));
  child.kill(signal);
  return ended;
}

describe('a move that is stopped', () => {
  it('takes everything back on Ctrl+C and on a terminate signal, at any point of the move', async () => {
    const points = [stepNames.indexOf('rename') + 1, stepNames.lastIndexOf('rename') + 1, stepCount, 3];
    for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]] as const) {
      for (const at of points) {
        for (const userMade of [false, true]) {
          const t = await target(`signal-${signal}-${at}-${userMade ? 'user' : 'new'}`, userMade);
          assert.equal(await stopChild(t, at, signal), code, `${signal} at step ${at}`);
          await targetAsBefore(t, userMade);
        }
      }
    }
    await sourceIntact();
  });

  it('keeps the marker after a kill; every command refuses, a new folder works', async () => {
    const t = await target('killed', false);
    assert.equal(await stopChild(t, stepNames.lastIndexOf('rename') + 1, 'SIGKILL'), null);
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
      for (const [target, why] of [[join(readOnlyParent, 'copy'), /could not|failed/u], [readOnlyTarget, /failed/u], [taken, /marked as unfinished/u]] as const) {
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
