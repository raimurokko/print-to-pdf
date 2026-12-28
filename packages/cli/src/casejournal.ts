/**
 * What: The case lock, the seal replacement and the journal that lets the
 *   next run finish a key holder's step that was cut short.
 * Why: Steps that change several files must never leave a case half done,
 *   and two runs must never change a case at the same time.
 * Security/quality: Exclusive lock file that follows no links. Before its
 *   journal is in place a step is taken back, afterwards it only goes
 *   forward. A journal is finished only when it fits the seal and a valid
 *   signature covers it (in a signed case); it is thrown away only when it
 *   is certain that nobody needs it any more. In doubt it stays.
 */

import { randomUUID } from 'node:crypto';
import { existsSync, readFileSync, renameSync, rmSync, type Stats } from 'node:fs';
import { hostname } from 'node:os';
import { lstat, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { CASE_FILE } from '@print-to-pdf/core';
import { onSignal } from './cleanup.ts';
import { refuseIncomplete } from './caseplace.ts';
import { freeLock, isLeft, type LockFs, NODE_LOCK_FS, takeLock } from './filelock.ts';
import { type Journal, type Move, plainInside, readJournal } from './casepending.ts';
import { checkSeal } from './caseseal.ts';
import { checkSignatures, sealSigningTrace, SIGNATURES, signStatement, stampHashes, statementText, storeStatement, type SignedStatement, type SigningInfo } from './casesign.ts';
import { CryptError, KEYS, LOCK_FILE, PENDING_FILE, type Pending, RECIPIENTS, SEAL_FILE, STALE_LOCK_MS, type SealLine, sha, linesOf } from './caseformat.ts';
import { syncFolder, writeDurable } from './durable.ts';

/**
 * What: Replaces the seal with new lines if it still holds the old ones.
 * Why: Two runs on the same case (a capture and a reseal, say) must not
 *   overwrite each other's lines.
 * Security/quality: New file plus rename (never half a seal); the old
 *   content is compared right before the rename and checked after it; a
 *   change in between is reported, never silently lost. The small window
 *   left between compare and rename is caught by the check afterwards.
 *   Call only inside withCaseLock (which first finishes a step cut short).
 */
export async function replaceSeal(dir: string, before: readonly string[], after: readonly string[]): Promise<void> {
  const text = `${after.join('\n')}\n`;
  const tmp = join(dir, `${SEAL_FILE}.${randomUUID()}.tmp`);
  try {
    await writeFile(tmp, text, { flag: 'wx', mode: 0o644 });
    const now = linesOf(await readFile(join(dir, SEAL_FILE), 'utf8'));
    if (now.length !== before.length || now.some((l, i) => l !== before[i])) throw new CryptError('broken', 'the case changed meanwhile; please try again');
    // In one go: a step for a stop signal that looks at the seal then sees
    // what really is there, not a rename still under way.
    renameSync(tmp, join(dir, SEAL_FILE));
  } catch (error) {
    await rm(tmp, { force: true }).catch(() => undefined);
    throw error;
  }
  if ((await readFile(join(dir, SEAL_FILE), 'utf8')) !== text) throw new CryptError('broken', 'the case changed meanwhile; please check it');
}

/**
 * What: Writes a signature, runs the step it belongs to, and removes the
 *   signature again if the step fails and its line is not in the seal.
 * Why: A signature for a line that never got into the seal must not stay;
 *   but a line in the seal without its signature makes the case invalid.
 * Security/quality: Removes only the file it wrote itself (see
 *   removeUnusedSignature).
 *   Call only inside withCaseLock (which first finishes a step cut short).
 */
export async function signedStep<T>(dir: string, statement: Parameters<typeof signStatement>[0], secretKey: string, step: () => Promise<T>): Promise<T> {
  return preparedStep(dir, signStatement(statement, secretKey), step);
}

/**
 * What: signedStep with a statement that was signed before.
 * Why: Signing takes seconds; what is prepared before the lock is taken is
 *   only written under it.
 * Security/quality: The same rules as signedStep. The caller makes sure
 *   that the case is still in the state the statement was made for. A
 *   signature of the same number (of a step that still waits) is moved
 *   aside by a rename, which needs no space, and comes back if this step
 *   fails, also if the rename itself reports an error although it was done;
 *   it goes only once this step is done. A step that failed after its
 *   journal was in place keeps its signature, as the next run needs it.
 */
export async function preparedStep<T>(dir: string, signed: SignedStatement, step: () => Promise<T>): Promise<T> {
  const file = join(dir, SIGNATURES, `${signed.statement.seq}.json`);
  const aside = `${file}.${randomUUID()}.tmp`;
  // Only a name that is certainly free is used again.
  const putBack = async (): Promise<void> => {
    if (await lstat(file).then(() => false, (e: NodeJS.ErrnoException) => e.code === 'ENOENT')) await rename(aside, file).catch(() => undefined);
  };
  const moved = await rename(file, aside).then(() => true, async (error: NodeJS.ErrnoException) => {
    if (error.code === 'ENOENT') return false;
    await putBack();
    throw error;
  });
  let result: T;
  try {
    await storeStatement(dir, signed);
    result = await step();
  } catch (error) {
    if (!(error instanceof CryptError && error.reason === 'step-waiting')) {
      await removeUnusedSignature(dir, signed);
      if (moved) await putBack();
    }
    throw error;
  }
  if (moved) await rm(aside, { force: true }).catch(() => undefined);
  return result;
}

/**
 * What: Removes the signature of a failed step, but only if the seal can be
 *   read, does not have the step's line, and the file is still the one this
 *   step wrote.
 * Why: A step can fail after its line got into the seal (reading it back
 *   fails, or another program adds a line at once), and another program may
 *   have put a signature of the same number there.
 * Security/quality: In doubt the file stays: a signature for a line that is
 *   not there is ignored, while a missing one makes the case invalid. The
 *   line is found by its hash, which the statement holds. Never throws, so
 *   the reason of the failure is not lost.
 */
async function removeUnusedSignature(dir: string, signed: SignedStatement): Promise<void> {
  const { seq, sealLineSha256 } = signed.statement;
  const file = join(dir, SIGNATURES, `${seq}.json`);
  const seal = await readFile(join(dir, SEAL_FILE), 'utf8').catch(() => undefined);
  if (seal === undefined || sha(linesOf(seal)[seq - 1] ?? '') === sealLineSha256) return;
  if ((await readFile(file, 'utf8').catch(() => undefined)) === statementText(signed)) await rm(file, { force: true }).catch(() => undefined);
}

/** Why a step with a journal cannot be finished now; "detail" names a file or a system code. */
export interface StepWait {
  /**
   * "changed-meanwhile": the seal changed while the step was being
   * finished; "files": a file is missing or not the right one;
   * "signature": no valid signature covers the step; "seal": the seal does
   * not fit the step; "not-json", "not-a-file": the journal itself;
   * "locked": another run is at work; "failed": the system refused, or
   * something else went wrong if there is no detail.
   */
  readonly why: 'changed-meanwhile' | 'files' | 'signature' | 'seal' | 'not-json' | 'not-a-file' | 'locked' | 'failed';
  readonly detail: string;
}

/** What became of a step that was cut short. */
export interface StepReport {
  readonly outcome: 'none' | 'finished' | 'dropped' | 'waiting';
  readonly kind?: Journal['kind'];
  /** Finished: whether a signature covers the step. */
  readonly signed?: boolean;
  /** Files put in place, although the step may still wait, that were missing or not as the seal had them. */
  readonly replaced?: readonly string[];
  readonly wait?: StepWait;
  /** Waiting: the journal itself could not be read. */
  readonly unreadable?: true;
  /** Waiting: the staged files the journal names. */
  readonly staged?: readonly string[];
}

/** Stops finishing a step, with the reason; never leaves this module. */
class Wait extends Error {
  readonly wait: StepWait;
  constructor(why: StepWait['why'], detail = '') {
    super(why);
    this.wait = { why, detail };
  }
}

/**
 * What: The reason in an error: that of a Wait, or the system's code.
 * Why: The user is told what stopped the step.
 * Security/quality: Never the text of another error: that of JSON.parse
 *   quotes the file, and so would bring any characters from the case onto
 *   the user's terminal.
 */
const waitOf = (error: unknown): StepWait => (error instanceof Wait ? error.wait : { why: 'failed', detail: (error as NodeJS.ErrnoException).code ?? '' });

/**
 * What: Puts new files in place together with the seal line that lists
 *   them, with a journal that lets the next run finish the step.
 * Why: A step that replaces files (reseal, adding a signing key) would
 *   leave a case that fails every check if it stopped between the first
 *   file and the new seal.
 * Security/quality: Everything the journal needs (the staged files, the
 *   signature and their folders) is on the disk before the journal is. What
 *   fails before that is taken back; afterwards the step only goes forward,
 *   by the same function as in any later run. If that fails twice, the
 *   error names the first reason and everything stays for the next run.
 *   Call only inside withCaseLock (which first finishes a step cut short).
 */
export async function stagedStep(dir: string, lines: readonly string[], after: readonly string[], files: ReadonlyArray<readonly [name: string, data: Uint8Array]>, signed?: SignedStatement): Promise<void> {
  const step = async (): Promise<void> => {
    const moves: Move[] = [];
    let text: string;
    try {
      for (const [to, data] of files) {
        const from = `${to}.${randomUUID()}.tmp`;
        moves.push({ from, to, sha256: sha(data) });
        await writeDurable(join(dir, from), data);
      }
      for (const folder of [KEYS, 'casekey', SIGNATURES, '.']) await syncFolder(join(dir, folder));
      // Compared before the journal, so a changed case stops the step while
      // all files are still as they were.
      const now = linesOf(await readFile(join(dir, SEAL_FILE), 'utf8'));
      if (now.length !== lines.length || now.some((l, i) => l !== lines[i])) throw new CryptError('broken', 'the case changed meanwhile; please try again');
      text = await placeJournal(dir, { schema: 'print-to-pdf/case-pending', schemaVersion: 1, baseSha256: sha(`${lines.join('\n')}\n`), sealText: `${after.join('\n')}\n`, moves });
    } catch (error) {
      for (const m of moves) await rm(join(dir, m.from), { force: true }).catch(() => undefined);
      throw error;
    }
    let first: StepWait | undefined;
    for (let tries = 0; tries < 2; tries += 1) {
      const report = await finishPending(dir, text);
      if (report.outcome === 'finished') return;
      first ??= report.wait ?? { why: 'changed-meanwhile', detail: PENDING_FILE };
    }
    throw new CryptError('step-waiting', `${first?.why}${first?.detail === '' ? '' : `: ${first?.detail}`}`);
  };
  await (signed === undefined ? step() : preparedStep(dir, signed, step));
}

/**
 * What: Puts the journal of this run's step in place and returns its text.
 *   A journal that lies there is replaced, and its staged files go.
 * Why: From the moment the journal lies there, the step must go forward; so
 *   the caller must know for certain whether it does.
 * Security/quality: New file, flushed, then a rename. If writing the file
 *   fails, the step has not begun. If the rename reports an error, the run
 *   looks: only if its journal is certainly not there does the step count as
 *   not begun. Of the replaced journal only staged files
 *   that pass the rules go (see removeStaged).
 */
async function placeJournal(dir: string, journal: Pending): Promise<string> {
  const text = JSON.stringify(journal);
  const old = await readJournal(dir);
  const tmp = join(dir, `${PENDING_FILE}.${randomUUID()}.tmp`);
  try {
    await writeDurable(tmp, text);
  } catch (error) {
    await rm(tmp, { force: true }).catch(() => undefined);
    throw error;
  }
  try {
    renameSync(tmp, join(dir, PENDING_FILE));
  } catch (error) {
    await rm(tmp, { force: true }).catch(() => undefined);
    const now = await readJournal(dir);
    if (now.state !== 'unreadable' && !((now.state === 'good' || now.state === 'bad') && now.text === text)) throw error;
  }
  await syncFolder(dir);
  if (old.state === 'good' || old.state === 'bad') await removeStaged(dir, old.state === 'good' ? old.journal.moves : old.moves).catch(() => undefined);
  return text;
}

/**
 * What: Removes the staged files of a journal, if every one of them is a
 *   plain file in the case (or absent) with no link on the way.
 * Why: Once a step is over, its staged files would only be in the way.
 * Security/quality: The names passed allowedMove before (see readJournal).
 *   If one of them is something else, nothing is removed: then someone else
 *   had a hand in it. Targets, signatures and keys are never touched.
 */
async function removeStaged(dir: string, moves: readonly Move[]): Promise<void> {
  for (const m of moves) if (!(await plainInside(dir, m.from))) return;
  for (const m of moves) await rm(join(dir, m.from), { force: true });
}

/** Tells whether one content begins with another, byte for byte. */
const beginsWith = (data: Buffer, start: Buffer): boolean => data.length >= start.length && data.subarray(0, start.length).equals(start);

/** Reads a file; undefined only if the system says that it is not there. */
async function readIfThere(file: string): Promise<Buffer | undefined> {
  return readFile(file).catch((error: NodeJS.ErrnoException) => {
    if (error.code === 'ENOENT') return undefined;
    throw error;
  });
}

/**
 * What: Finishes a step a key holder started but did not end, or throws its
 *   journal away if it is certain that nobody needs it. "own" is the text of
 *   the journal this very run has just put in place.
 * Why: Runs at the start of every change under the case lock, so a case
 *   left half done by a crash, a full disk or Ctrl+C is whole again.
 * Security/quality:
 *   - Never throws; whatever stops it is named, and then nothing is
 *     removed. This run's own journal is never thrown away.
 *   - A journal that breaks the fixed form goes at once (see readJournal).
 *     One in the form goes unfinished only if the seal has gone another way
 *     and the case is whole, or destroyed, without it. Empty lines in the
 *     seal mean nothing, here as in every other check of it.
 *   - What is finished, and how, is decided in completeStep.
 */
async function finishPending(dir: string, own?: string): Promise<StepReport> {
  const lying = await readJournal(dir);
  if (lying.state === 'none') return { outcome: 'none' };
  if (own !== undefined && ((lying.state !== 'good' && lying.state !== 'unreadable') || (lying.state === 'good' && lying.text !== own))) return { outcome: 'waiting', wait: { why: 'changed-meanwhile', detail: PENDING_FILE } };
  if (lying.state === 'not-json' || lying.state === 'not-a-file') return { outcome: 'waiting', wait: { why: lying.state, detail: PENDING_FILE } };
  if (lying.state === 'unreadable') return { outcome: 'waiting', wait: waitOf(lying.error), unreadable: true };
  // Filled while files are put in place, so it is known even if the step stops then.
  const replaced: string[] = [];
  const waiting = (error: unknown): StepReport => ({ outcome: 'waiting', wait: waitOf(error), ...(replaced.length === 0 ? {} : { replaced }), ...(lying.state === 'good' ? { kind: lying.journal.kind, staged: lying.journal.moves.map((m) => m.from) } : {}) });
  const drop = async (moves: readonly Move[]): Promise<StepReport> => {
    await removeStaged(dir, moves);
    await rm(join(dir, PENDING_FILE), { force: true });
    return { outcome: 'dropped' };
  };
  try {
    if (lying.state === 'bad') return await drop(lying.moves);
    const { journal } = lying;
    const start = await readIfThere(join(dir, SEAL_FILE));
    if (start === undefined) throw new Wait('seal', SEAL_FILE);
    const wanted = Buffer.from(journal.sealText);
    if (!beginsWith(start, wanted) && sha(`${linesOf(start.toString('utf8')).join('\n')}\n`) !== journal.baseSha256) {
      if (own !== undefined) throw new Wait('changed-meanwhile');
      // A seal that is a beginning of the wanted one is only too short.
      if (!beginsWith(wanted, start) && (await wholeWithout(dir))) return await drop(journal.moves);
      throw new Wait('seal', SEAL_FILE);
    }
    const signed = await completeStep(dir, journal, start, wanted, replaced);
    // Only leftovers remain; the step is done even if they cannot be removed.
    await drop(journal.moves).catch(() => undefined);
    return { outcome: 'finished', kind: journal.kind, signed, replaced };
  } catch (error) {
    return waiting(error);
  }
}

/**
 * What: Tells whether a case is whole, or destroyed, as it is, with the
 *   journal left out of account.
 * Why: Only then does nobody need an overtaken journal any more.
 * Security/quality: The full case check. A destruction that a signed case
 *   has no signature for does not count.
 */
async function wholeWithout(dir: string): Promise<boolean> {
  const seal = await checkSeal(dir).catch(() => undefined);
  return seal !== undefined && (seal.ok || (seal.destroyed !== undefined && seal.signature?.state !== 'invalid'));
}

/**
 * What: Finishes a step whose journal fits the seal: "start" is the seal as
 *   it is, "wanted" the one the step makes. Returns whether a signature
 *   covers the step, and adds to "replaced" each file it put in the place of
 *   one that was missing or not as the seal had it.
 * Why: The same way forward for the run that began the step and for any
 *   later one.
 * Security/quality:
 *   - No links are followed; each file is the one the new line lists; in a
 *     signed case the step's signature must be valid with the signing key in
 *     case.json. A sign of an earlier key in the seal while case.json names
 *     none means that someone took it out: never finished.
 *   - The new seal is on the disk before the first file is replaced, so a
 *     full disk stops the step while nothing is half done.
 *   - Only files that are not new yet are replaced. If the seal has further
 *     lines, only those count whose hash its last list still has.
 *   - The seal is compared byte for byte right before the first file and
 *     right before the seal itself is replaced, so a line someone else added
 *     is kept, except in the very short window between the last comparison
 *     and the rename.
 *   - The seal does not list case.json. It is named if anything but the key
 *     was different, or if it already named another key than the new one.
 */
async function completeStep(dir: string, journal: Journal, start: Buffer, wanted: Buffer, replaced: string[]): Promise<boolean> {
  const there = beginsWith(start, wanted);
  const further = there && start.length > wanted.length;
  const listed = (lines: readonly string[]): Readonly<Record<string, string>> => lines.map((l) => JSON.parse(l) as SealLine).reverse().find((l) => l.files !== undefined)?.files ?? {};
  const now = further ? listed(linesOf(start.toString('utf8'))) : journal.files;
  const moves = journal.moves.filter((m) => m.to === CASE_FILE || now[m.to] === m.sha256);
  const earlier = listed(journal.before);
  let caseJson: Buffer = await readFile(join(dir, CASE_FILE));
  const onDisk = JSON.parse(caseJson.toString('utf8')) as StepInfo;
  const open: Move[] = [];
  /** Targets that are not as the seal had them. */
  const differing = new Set<string>();
  for (const m of moves) {
    for (const name of [m.from, m.to]) if (!(await plainInside(dir, name))) throw new Wait('files', name);
    const placed = await readIfThere(join(dir, m.to));
    let data = placed;
    if (placed === undefined || sha(placed) !== m.sha256) {
      data = await readIfThere(join(dir, m.from));
      if (data === undefined || sha(data) !== m.sha256) throw new Wait('files', m.from);
      open.push(m);
      const was = earlier[m.to];
      if (was !== undefined && (placed === undefined || sha(placed) !== was)) differing.add(m.to);
    }
    if (m.to === CASE_FILE) caseJson = data as Buffer;
  }
  const info = JSON.parse(caseJson.toString('utf8')) as StepInfo;
  const otherKey = onDisk.encrypted?.signing !== undefined && JSON.stringify(onDisk.encrypted.signing) !== JSON.stringify(info.encrypted?.signing);
  if (otherKey || withoutSigning(onDisk) !== withoutSigning(info)) differing.add(CASE_FILE);
  if (info.encrypted?.signing === undefined && (journal.kind === 'signing-key' || sealSigningTrace(journal.before) !== undefined)) throw new Wait('signature', CASE_FILE);
  const signed = onDisk.encrypted?.signing !== undefined || info.encrypted?.signing !== undefined;
  if (signed) {
    const recipients = new Map<string, Uint8Array>();
    for (const r of info.encrypted?.recipients ?? []) if (typeof r.id === 'string' && /^[0-9a-f]{64}$/u.test(r.id)) recipients.set(`${RECIPIENTS}/${r.id}.pub`, new Uint8Array(await readFile(join(dir, RECIPIENTS, `${r.id}.pub`))));
    const check = await checkSignatures(dir, info.caseId, { caseJson: new Uint8Array(caseJson), recipients, sealText: journal.sealText, stamps: await stampHashes(dir) }, journal.after);
    if (check.state !== 'valid' || check.seq !== journal.after.length) throw new Wait('signature', `${SIGNATURES}/${journal.after.length}.json`);
  }
  const seal = join(dir, SEAL_FILE);
  const tmp = join(dir, `${SEAL_FILE}.${randomUUID()}.tmp`);
  const unchanged = (): void => {
    if (!readFileSync(seal).equals(start)) throw new Wait('changed-meanwhile');
  };
  try {
    if (!there) await writeDurable(tmp, wanted);
    if (open.length > 0) {
      unchanged();
      for (const m of open) {
        try {
          renameSync(join(dir, m.from), join(dir, m.to));
        } finally {
          // A rename can report an error although it was done. Both names are
          // looked at: if the whole drive is gone, nothing was replaced.
          if (differing.has(m.to) && !existsSync(join(dir, m.from)) && existsSync(join(dir, m.to))) replaced.push(m.to);
        }
      }
      for (const m of open) if (sha(await readFile(join(dir, m.to))) !== m.sha256) throw new Wait('files', m.to);
    }
    for (const folder of [KEYS, 'casekey', '.']) await syncFolder(join(dir, folder));
    if (!there) {
      unchanged();
      renameSync(tmp, seal);
      if (!(await readFile(seal)).equals(wanted)) throw new Wait('changed-meanwhile');
      await syncFolder(dir);
    }
  } catch (error) {
    await rm(tmp, { force: true }).catch(() => undefined);
    throw error;
  }
  return signed;
}

/** case.json as far as finishing a step reads it. */
interface StepInfo {
  readonly caseId: string;
  readonly encrypted?: { readonly signing?: SigningInfo; readonly recipients?: ReadonlyArray<{ readonly id?: string }> };
}

/** case.json without its signing key, as text to compare. */
const withoutSigning = (info: StepInfo): string => JSON.stringify({ ...info, encrypted: { ...info.encrypted, signing: undefined } });

/**
 * What: Runs one change of an encrypted case while holding its lock file.
 * Why: Adding a capture, resealing and destroying each rewrite envelopes
 *   and the seal in several steps; two of them at once (for example a
 *   capture device and a reseal on a shared drive) would overwrite each
 *   other's work.
 * Security/quality: The lock is created exclusively (it fails if it
 *   exists) and removed afterwards, also on a stop signal (only if
 *   it is still this run's own). A lock is taken over at once when it names
 *   this computer and a process that no longer runs, otherwise after 15
 *   minutes, so a crash never blocks the case for long. A step cut short is
 *   finished or dropped from its journal by the next run. The seal is
 *   still compared before it is replaced, as a second guard. A case that
 *   is marked as unfinished is refused before anything is written.
 */
async function withCaseLockRaw<T>(dir: string, work: () => Promise<T>, fs: LockFs = NODE_LOCK_FS): Promise<T> {
  await refuseIncomplete(dir);
  const lock = join(dir, LOCK_FILE);
  const body = `${JSON.stringify({ pid: process.pid, host: hostname(), at: new Date().toISOString(), id: randomUUID() })}\n`;
  // On a stop signal the lock goes too, but only while it is still this
  // run's own (never another run's that took it over). Registered before it
  // is made, so there is no moment in which it would stay.
  const forget = onSignal(() => {
    if (readFileSync(lock, 'utf8') === body) rmSync(lock, { force: true });
  });
  try {
    await takeLock(fs, lock, body, 0o644, async (tries) => {
      // Never followed: a link or folder in its place is refused; a stale
      // lock is removed and created anew, exclusively.
      const info = await lstat(lock).catch(() => undefined);
      if (info !== undefined && !info.isFile()) throw new CryptError('broken', `${LOCK_FILE} is not a plain file`);
      if (info !== undefined && (await leftOver(lock, info))) return true;
      // Gone since the try to create it: try again, but remove nothing, as
      // the next lock there belongs to another run.
      if (info === undefined && tries <= 200) return false;
      // A lock another run may still hold is no fault of the case: its own
      // reason lets the message say so plainly instead of blaming the case.
      throw new CryptError('locked', LOCK_FILE);
    });
    try {
      return await work();
    } finally {
      await freeLock(fs, lock, body);
    }
  } finally {
    // Unregistered last, so a stop while waiting to free it is covered.
    forget();
  }
}

/**
 * What: Tells whether a lock file names this computer and a process that
 *   no longer runs.
 * Why: A run ended hard (kill, crash) must not block the case for the full
 *   15 minutes when it is certain that it is gone.
 * Security/quality: Only a lock written on this very computer counts (a
 *   shared drive may hold one from another computer, whose process numbers
 *   mean nothing here); an unreadable lock, one without a computer name or
 *   a process that exists (or cannot be asked) is not taken over early.
 */
async function heldByDeadProcess(lock: string): Promise<boolean> {
  // An empty, cut-short or garbled lock (a crash while it was written) is
  // treated like one without a computer name: taken over after 15 minutes,
  // never blamed on the case.
  const held = await readFile(lock, 'utf8').then(
    (t) => {
      try {
        return JSON.parse(t) as { pid?: unknown; host?: unknown } | null;
      } catch {
        return undefined;
      }
    },
    () => undefined,
  );
  if (held === undefined || held === null || typeof held !== 'object' || held.host !== hostname() || typeof held.pid !== 'number' || !Number.isInteger(held.pid) || held.pid <= 0 || held.pid === process.pid) return false;
  try {
    process.kill(held.pid, 0);
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ESRCH';
  }
}

/** Runs a change under the case lock, after finishing a step cut short. */
export async function withCaseLock<T>(dir: string, work: () => Promise<T>, fs: LockFs = NODE_LOCK_FS): Promise<T> {
  return withCaseLockRaw(dir, async () => {
    await finishPending(dir);
    return work();
  }, fs);
}

/**
 * What: Finishes a step a key holder left half done, under the case lock,
 *   and says what became of it.
 * Why: Opening and checking must see the case whole; they call this first.
 * Security/quality: Nothing is written without a journal. Never throws: a
 *   case that cannot be locked (another run, a read-only medium) is left as
 *   it is, and the reason is handed on.
 */
export async function finishStep(dir: string): Promise<StepReport> {
  const lying = await readJournal(dir);
  if (lying.state === 'none') return { outcome: 'none' };
  return withCaseLockRaw(dir, () => finishPending(dir)).catch((error: unknown) => ({
    outcome: 'waiting' as const,
    wait: error instanceof CryptError && error.reason === 'locked' ? { why: 'locked' as const, detail: LOCK_FILE } : waitOf(error),
    ...(lying.state === 'good' ? { kind: lying.journal.kind, staged: lying.journal.moves.map((m) => m.from) } : {}),
    ...(lying.state === 'unreadable' ? { unreadable: true as const } : {}),
  }));
}

/** Like finishStep, but only the outcome. */
export async function finishInterrupted(dir: string): Promise<StepReport['outcome']> {
  return (await finishStep(dir)).outcome;
}

/** How long a second look waits for another run to end. */
const SECOND_LOOK_MS = 5000;

/**
 * What: Finishes a step cut short, then looks at the case. If it is not
 *   whole, waits a few seconds for another run to end, finishes again and
 *   looks once more; only that second look counts. "preliminary" says that
 *   another run was still at work then.
 * Why: Whoever looks while another run replaces files sees a state that
 *   never lasts, and must not be told that someone changed the case.
 * Security/quality: A whole case costs one look. The wait is bounded, and
 *   a lock that is left over does not count. A finding is never held back,
 *   only marked. The files that either try replaced are all named.
 */
export async function lookTwice<T>(dir: string, look: () => Promise<T>, whole: (seen: T) => boolean): Promise<{ readonly seen: T; readonly step: StepReport; readonly preliminary: boolean }> {
  const first = await finishStep(dir);
  const seen = await look();
  if (whole(seen)) return { seen, step: first, preliminary: false };
  const until = Date.now() + SECOND_LOOK_MS;
  let held = await heldByOther(dir);
  while (held && Date.now() < until) {
    await new Promise((r) => setTimeout(r, 100));
    held = await heldByOther(dir);
  }
  const second = await finishStep(dir);
  const again = await look();
  // What the first try did is not forgotten; that it had to wait is.
  const last = second.outcome === 'none' && first.outcome !== 'waiting' ? first : second;
  const replaced = [...new Set([...(first.replaced ?? []), ...(second.replaced ?? [])])];
  const step = replaced.length === 0 ? last : { ...last, replaced };
  return { seen: again, step, preliminary: !whole(again) && (held || (await heldByOther(dir))) };
}

/** Tells whether another run holds the case lock now (a left-over lock does not count, nor one this process could not remove). */
async function heldByOther(dir: string): Promise<boolean> {
  const lock = join(dir, LOCK_FILE);
  const info = await lstat(lock).catch(() => undefined);
  return info !== undefined && info.isFile() && !(await leftOver(lock, info)) && !(await isLeft(lock));
}

/** Tells whether a lock is older than any run takes, or names a process that has ended. */
async function leftOver(lock: string, info: Stats): Promise<boolean> {
  return Date.now() - info.mtimeMs >= STALE_LOCK_MS || heldByDeadProcess(lock);
}
