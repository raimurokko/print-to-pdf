/**
 * What: The case lock, the seal replacement and the journal that lets the
 *   next run finish a key holder's step that was cut short.
 * Why: Steps that change several files must never leave a case half done,
 *   and two runs must never change a case at the same time.
 * Security/quality: Exclusive lock file that follows no links; a journal
 *   is finished only when a valid signature covers it, otherwise dropped
 *   without touching any target.
 */

import { randomUUID } from 'node:crypto';
import { readFileSync, renameSync, rmSync } from 'node:fs';
import { hostname } from 'node:os';
import { lstat, open, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { CASE_FILE } from '@print-to-pdf/core';
import { onSignal } from './cleanup.ts';
import { refuseIncomplete } from './caseplace.ts';
import { freeLock, type LockFs, NODE_LOCK_FS, takeLock } from './filelock.ts';
import { checkSignatures, SIGNATURES, signStatement, stampHashes, statementText, storeStatement, type SignedStatement, type SigningInfo } from './casesign.ts';
import { CASE_RECIPIENT, CryptError, KEYS, LOCK_FILE, PENDING_FILE, type Pending, RECIPIENTS, SEAL_FILE, SIGNING_AGE, STALE_LOCK_MS, type SealLine, sha, linesOf } from './caseformat.ts';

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
  await writeFile(tmp, text, { flag: 'wx', mode: 0o644 });
  const now = linesOf(await readFile(join(dir, SEAL_FILE), 'utf8'));
  if (now.length !== before.length || now.some((l, i) => l !== before[i])) {
    await rm(tmp, { force: true });
    throw new CryptError('broken', 'the case changed meanwhile; please try again');
  }
  // In one go: a step for a stop signal that looks at the seal then sees
  // what really is there, not a rename still under way.
  renameSync(tmp, join(dir, SEAL_FILE));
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
 *   that the case is still in the state the statement was made for.
 */
export async function preparedStep<T>(dir: string, signed: SignedStatement, step: () => Promise<T>): Promise<T> {
  await storeStatement(dir, signed);
  try {
    return await step();
  } catch (error) {
    // Once a journal is in place the signature belongs to it.
    if (!(await stat(join(dir, PENDING_FILE)).then(() => true, () => false))) await removeUnusedSignature(dir, signed);
    throw error;
  }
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

/**
 * What: Writes bytes to a new file and forces them to the disk.
 * Why: The journal and staged files must survive a power cut or a pulled
 *   stick before anything they describe is put in place.
 * Security/quality: Created exclusively (never follows a link), flushed
 *   with fsync, then closed.
 */
async function writeDurable(file: string, data: Uint8Array | string): Promise<void> {
  const handle = await open(file, 'wx', 0o644);
  try {
    await handle.writeFile(data);
    await handle.sync();
  } finally {
    await handle.close();
  }
}

/** Flushes a folder's entries (best effort; not every system allows it). */
async function syncFolder(folder: string): Promise<void> {
  const handle = await open(folder, 'r').catch(() => undefined);
  if (handle === undefined) return;
  try {
    await handle.sync().catch(() => undefined);
  } finally {
    await handle.close();
  }
}

/**
 * What: Tells whether a journal move names one of the files a key
 *   holder's step replaces, staged next to it under a temporary name.
 * Why: A journal is read from a folder others can write to; it must never
 *   move or delete anything else.
 * Security/quality: Exact allow-list of targets; the staged name must be
 *   the target plus a random suffix in the same folder; no other
 *   separators, drive letters or "..".
 */
function allowedMove(m: unknown): m is { from: string; to: string; sha256: string } {
  if (typeof m !== 'object' || m === null) return false;
  const { from, to, sha256 } = m as Record<string, unknown>;
  if (typeof from !== 'string' || typeof to !== 'string' || typeof sha256 !== 'string' || !/^[0-9a-f]{64}$/u.test(sha256)) return false;
  const target = to === CASE_FILE || to === SIGNING_AGE || to === CASE_RECIPIENT || /^keys\/[A-Za-z0-9_.-]+\.json$/u.test(to);
  if (!target || to.includes('..')) return false;
  return new RegExp(`^${to.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')}\\.[0-9a-f-]{36}\\.tmp$`, 'u').test(from);
}

/**
 * What: Tells whether a path inside the case is a plain file or absent,
 *   with no link anywhere on the way.
 * Why: A link placed by someone with write access would let a rename or
 *   removal reach outside the case.
 * Security/quality: lstat on every part; the folder itself must stay where
 *   it resolves.
 */
async function plainInside(dir: string, name: string): Promise<boolean> {
  const parts = name.split('/');
  let at = dir;
  for (const [i, part] of parts.entries()) {
    at = join(at, part);
    const info = await lstat(at).catch(() => undefined);
    if (info === undefined) return i === parts.length - 1;
    if (info.isSymbolicLink()) return false;
    if (i < parts.length - 1 ? !info.isDirectory() : !info.isFile()) return false;
  }
  return true;
}

/**
 * What: Puts staged files in place and the new seal after them, with a
 *   journal that lets the next run finish the step if this one is cut
 *   short.
 * Why: A step that replaces files in place (reseal, adding a signing key)
 *   leaves a case that fails every check if it stops between the first
 *   rename and the new seal.
 * Security/quality: The journal and staged files are flushed to disk
 *   before the first rename; the step's signature already exists. If
 *   anything fails once the journal is there, the step is finished from
 *   the journal (never half undone).
 *   Call only inside withCaseLock (which first finishes a step cut short).
 */
export async function commitStaged(dir: string, lines: readonly string[], after: readonly string[], moves: ReadonlyArray<{ readonly from: string; readonly to: string; readonly sha256: string }>): Promise<void> {
  const journal: Pending = { schema: 'print-to-pdf/case-pending', schemaVersion: 1, baseSha256: sha(`${lines.join('\n')}\n`), sealText: `${after.join('\n')}\n`, moves };
  const tmp = join(dir, `${PENDING_FILE}.${randomUUID()}.tmp`);
  await writeDurable(tmp, JSON.stringify(journal));
  await rename(tmp, join(dir, PENDING_FILE));
  for (const folder of [dir, join(dir, KEYS), join(dir, 'casekey')]) await syncFolder(folder);
  try {
    for (const m of moves) await rename(join(dir, m.from), join(dir, m.to));
    await replaceSeal(dir, lines, after);
    await rm(join(dir, PENDING_FILE), { force: true });
  } catch (error) {
    if ((await finishPending(dir)) !== 'finished') throw error;
  }
}

/**
 * What: Finishes (or drops) a step a key holder started but did not end.
 * Why: Runs at the start of every change under the case lock, so a case
 *   left half done by a crash, a pulled stick or Ctrl+C is whole again.
 * Security/quality:
 *   - Only the files a reseal or a signing-key upgrade replaces may be
 *     moved, each staged next to its target; no links are followed.
 *   - The journal must continue the current seal by exactly one key-holder
 *     line ("resealed" or "signing-key"), and that line must list every
 *     moved file with the journal's hash (case.json only in an upgrade).
 *   - A signed case is checked with the signing key in case.json as it is
 *     on disk (and the expected fingerprint, if any): a valid signature
 *     must cover the state after the step. A journal anyone else wrote
 *     cannot meet this and is dropped.
 *   - Dropping removes only staged temporary files, never a target; any
 *     unreadable or odd journal is dropped, never left to block the case.
 */
async function finishPending(dir: string, fingerprint?: string): Promise<'none' | 'finished' | 'dropped'> {
  const text = await readFile(join(dir, PENDING_FILE), 'utf8').catch(() => undefined);
  if (text === undefined) return 'none';
  let moves: Array<{ from: string; to: string; sha256: string }> = [];
  const drop = async (): Promise<'dropped'> => {
    for (const m of moves) if (await plainInside(dir, m.from)) await rm(join(dir, m.from), { force: true });
    await rm(join(dir, PENDING_FILE), { force: true });
    return 'dropped';
  };
  try {
    const j = JSON.parse(text) as Partial<Pending> | null;
    if (j === null || typeof j !== 'object' || j.schema !== 'print-to-pdf/case-pending' || j.schemaVersion !== 1 || typeof j.sealText !== 'string' || typeof j.baseSha256 !== 'string' || !Array.isArray(j.moves)) return await drop();
    if (!j.moves.every(allowedMove)) return await drop();
    moves = j.moves.map((m) => ({ ...m }));
    for (const m of moves) if (!(await plainInside(dir, m.from)) || !(await plainInside(dir, m.to))) return await drop();
    const current = await readFile(join(dir, SEAL_FILE), 'utf8');
    if (sha(current) === sha(j.sealText)) {
      // The step ended; only the journal and leftovers remain.
      return (await drop(), 'finished');
    }
    if (sha(current) !== j.baseSha256) return await drop();
    const before = linesOf(current);
    const after = linesOf(j.sealText);
    if (after.length !== before.length + 1 || before.some((l, i) => l !== after[i])) return await drop();
    const last = JSON.parse(after[after.length - 1] as string) as SealLine | null;
    if (last === null || typeof last !== 'object' || last.prev !== sha(before[before.length - 1] as string) || last.seq !== after.length || last.action !== 'locked' || (last.reason !== 'resealed' && last.reason !== 'signing-key')) return await drop();
    const onDisk = new Uint8Array(await readFile(join(dir, CASE_FILE)));
    const nowInfo = JSON.parse(new TextDecoder().decode(onDisk)) as { caseId: string; encrypted?: { signing?: SigningInfo; recipients?: Array<{ id?: string }> } };
    // Every moved file must be one the new line lists with this hash;
    // case.json only in an upgrade of a case that has no signing key yet.
    let caseJson = onDisk;
    for (const m of moves) {
      const placed = await readFile(join(dir, m.to)).catch(() => undefined);
      const staged = await readFile(join(dir, m.from)).catch(() => undefined);
      const data = staged !== undefined && sha(staged) === m.sha256 ? staged : placed !== undefined && sha(placed) === m.sha256 ? placed : undefined;
      if (data === undefined) return await drop();
      if (m.to === CASE_FILE) {
        if (last.reason !== 'signing-key' || nowInfo.encrypted?.signing !== undefined) return await drop();
        caseJson = new Uint8Array(data);
      } else if (last.files?.[m.to] !== m.sha256) return await drop();
    }
    const info = JSON.parse(new TextDecoder().decode(caseJson)) as typeof nowInfo;
    if (nowInfo.encrypted?.signing !== undefined || info.encrypted?.signing !== undefined) {
      const recipients = new Map<string, Uint8Array>();
      for (const r of info.encrypted?.recipients ?? []) if (typeof r.id === 'string' && /^[0-9a-f]{64}$/u.test(r.id)) recipients.set(`${RECIPIENTS}/${r.id}.pub`, new Uint8Array(await readFile(join(dir, RECIPIENTS, `${r.id}.pub`))));
      const check = await checkSignatures(dir, info.caseId, { caseJson, recipients, sealText: j.sealText, stamps: await stampHashes(dir) }, after, fingerprint);
      if (check.state !== 'valid' || check.seq !== after.length) return await drop();
    }
    for (const m of moves) if (await lstat(join(dir, m.from)).then(() => true, () => false)) await rename(join(dir, m.from), join(dir, m.to));
    const tmp = join(dir, `${SEAL_FILE}.${randomUUID()}.tmp`);
    await writeDurable(tmp, j.sealText);
    await rename(tmp, join(dir, SEAL_FILE));
    await rm(join(dir, PENDING_FILE), { force: true });
    return 'finished';
  } catch {
    return drop().catch(() => 'dropped' as const);
  }
}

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
      if (info !== undefined && (Date.now() - info.mtimeMs >= STALE_LOCK_MS || (await heldByDeadProcess(lock)))) return true;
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
 * What: Finishes a step a key holder left half done, under the case lock.
 * Why: Opening and checking must see the case whole; they call this first.
 * Security/quality: See finishPending; nothing happens without a journal,
 *   and a case that cannot be locked (read-only medium) is left as it is.
 */
export async function finishInterrupted(dir: string): Promise<'none' | 'finished' | 'dropped'> {
  if (!(await stat(join(dir, PENDING_FILE)).then(() => true, () => false))) return 'none';
  let outcome: 'none' | 'finished' | 'dropped' = 'none';
  await withCaseLockRaw(dir, async () => {
    outcome = await finishPending(dir).catch(() => 'none' as const);
  }).catch(() => undefined);
  return outcome;
}
