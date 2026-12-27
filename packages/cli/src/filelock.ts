/**
 * What: Takes and frees lock files, and repeats a file step while the
 *   system refuses it only for a moment.
 * Why: Windows can refuse a name with EPERM or EBUSY for a short time, for
 *   example while the file is being deleted or a virus scanner reads it.
 *   Without a short wait, a run would fail although nothing is wrong.
 * Security/quality:
 *   - Locks are created exclusively, never over an existing file.
 *   - The same codes can also mean a lasting refusal, so every wait is
 *     bounded and ends with the system's own error, not with a guess.
 *   - Whether an old lock may go is asked anew before every try to remove
 *     it, so a wait never ends in removing the new lock of another run.
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import { closeSync, openSync, rmSync, writeFileSync } from 'node:fs';
import { readFile, rename, rm } from 'node:fs/promises';

/** The changing file steps around a lock, and the pause (replaced in tests). */
export interface LockFs {
  /** Creates a new file; fails if the name is taken. */
  create(path: string, text: string, mode: number): Promise<void>;
  rename(from: string, to: string): Promise<void>;
  /** Removes a file; a missing one is fine. */
  remove(path: string): Promise<void>;
  wait(ms: number): Promise<void>;
}

/**
 * What: The real file steps.
 * Why: Tests put a failing step in their place; a run never does.
 * Security/quality: New files never replace an existing one ("wx"). They
 *   are made in one go: a write in the background would still be carried out
 *   after a stop signal was dealt with, and the lock would stay for good.
 */
export const NODE_LOCK_FS: LockFs = {
  create: async (path, text, mode) => createWhole(path, text, mode),
  rename: (from, to) => rename(from, to),
  remove: (path) => rm(path, { force: true }),
  wait: (ms) => new Promise((r) => setTimeout(r, ms)),
};

/** Errors after which a file cut short could not be removed, either. */
const cutShort = new WeakSet<object>();

/**
 * What: Creates a new file with its whole text, or leaves none behind.
 * Why: On a full disk a file can be created but not filled; an empty lock
 *   names no process, so it would block everyone for its full lifetime.
 * Security/quality: Created exclusively, so what goes if writing fails is
 *   the file made here a moment ago: nothing else runs in this process in
 *   between, and other runs leave a new lock alone. The first error is the
 *   one that is reported.
 */
function createWhole(path: string, text: string, mode: number): void {
  const file = openSync(path, 'wx', mode);
  try {
    writeFileSync(file, text);
    closeSync(file);
  } catch (error) {
    try {
      rmSync(path, { force: true });
    } catch {
      // The error of the writing counts; takeLock remembers the file.
      cutShort.add(error as object);
    }
    try {
      closeSync(file);
    } catch {
      // Closed before.
    }
    throw error;
  }
}

/** Pause between two tries. */
const PAUSE_MS = 25;
/** How many busy answers are waited out (about a second). */
const BUSY_TRIES = 40;

/**
 * What: Waits a moment if an error may pass by itself; otherwise, or after
 *   too many tries, throws that error.
 * Why: One rule for all steps on what is worth another try.
 * Security/quality: Only EPERM and EBUSY; EACCES nearly always means
 *   missing rights and is reported at once.
 */
async function waitOrThrow(fs: LockFs, error: unknown, tries: number): Promise<void> {
  const code = (error as NodeJS.ErrnoException).code;
  if ((code !== 'EPERM' && code !== 'EBUSY') || tries >= BUSY_TRIES) throw error;
  await fs.wait(PAUSE_MS);
}

/**
 * What: Runs one file step and repeats it while the file is busy.
 * Why: Renaming and removing can meet the same short refusal as creating.
 * Security/quality: Bounded; use it only for files of this run's own.
 */
export async function whileBusy(fs: LockFs, step: () => Promise<void>): Promise<void> {
  for (let busy = 0; ; busy += 1) {
    try {
      return await step();
    } catch (error) {
      await waitOrThrow(fs, error, busy);
    }
  }
}

/**
 * What: Takes a lock file. If one is there already, `isStale` decides: true
 *   removes it, false waits a moment, an error gives up. It gets the number
 *   of tries so far.
 * Why: Every lock has its own rules for its age and for how long to wait.
 * Security/quality: `isStale` is asked again before every try to remove
 *   the lock (see the module comment). A lock this process left itself is
 *   cleared first (clearLeft); if that fails, its error is the reason, not
 *   "another run". "text" must differ for every holder.
 */
export async function takeLock(fs: LockFs, lock: string, text: string, mode: number, isStale: (tries: number) => Promise<boolean>): Promise<void> {
  for (let tries = 0, busy = 0; ; tries += 1) {
    try {
      return await fs.create(lock, text, mode);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') {
        if (cutShort.has(error as object)) remember(fs, lock, { text, cut: true });
        await waitOrThrow(fs, error, busy);
        busy += 1;
        continue;
      }
    }
    if (left.has(lock)) {
      try {
        await clearLeft(fs, lock);
      } catch (error) {
        await waitOrThrow(fs, error, busy);
        busy += 1;
      }
    } else if (await isStale(tries)) {
      try {
        await fs.remove(lock);
      } catch (error) {
        await waitOrThrow(fs, error, busy);
        busy += 1;
      }
    } else {
      busy = 0;
      await fs.wait(PAUSE_MS);
    }
  }
}

/**
 * What: Frees a lock this process holds; "text" is what it wrote into it.
 * Why: Always the last step, after the work is done or has failed.
 * Security/quality: Never throws: a lock that cannot be removed must not
 *   turn finished work into an error, nor hide an earlier error. It is not
 *   passed over in silence either: the lock is remembered, so the next
 *   takeLock in this process clears it, and the command names it at its end
 *   if it is still there (see namingLeftLocks).
 */
export async function freeLock(fs: LockFs, lock: string, text: string): Promise<void> {
  try {
    await whileBusy(fs, () => fs.remove(lock));
  } catch {
    remember(fs, lock, { text, cut: false });
  }
}

/** What this process wrote into a lock it could not remove; "cut": perhaps only a beginning of it, as writing failed. */
interface Left {
  readonly text: string;
  readonly cut: boolean;
}
/** Locks of this process that could not be removed. */
const left = new Map<string, Left>();
/** Of these, the ones left by the command that is running (commands may run side by side). */
const leftInCommand = new AsyncLocalStorage<Map<string, LockFs>>();

/**
 * What: Keeps in mind a lock of this process that could not be removed.
 * Why: The next takeLock clears it, and the command names it at its end.
 * Security/quality: Memory only; nothing is written.
 */
function remember(fs: LockFs, lock: string, what: Left): void {
  left.set(lock, what);
  leftInCommand.getStore()?.set(lock, fs);
}

/**
 * What: Tells whether a lock is one this process made and could not remove.
 * Why: It must not be taken for the lock of another run at work.
 * Security/quality: The content counts, not the process number: a lock cut
 *   short names none, and another run may have made a new one since. A lock
 *   that cannot be read counts as another run's.
 */
export async function isLeft(lock: string): Promise<boolean> {
  const was = left.get(lock);
  if (was === undefined) return false;
  return readFile(lock, 'utf8').then((now) => stillOurs(was, now), () => false);
}

/** Whether a lock holds what this process wrote; where writing failed, a beginning of it counts, too. */
const stillOurs = (was: Left, now: string): boolean => now === was.text || (was.cut && was.text.startsWith(now));

/**
 * What: Removes a lock this process could not remove before; does nothing
 *   if there is none, throws if it still cannot be removed.
 * Why: Otherwise the process would take its own left lock for one of
 *   another run.
 * Security/quality: Only a lock that still holds exactly what this process
 *   wrote goes (each holder writes a text of its own), not one another run
 *   has put there before it is read. Where writing it failed, a beginning
 *   of that text counts, too. The entry is taken out before the
 *   first wait, so two calls at once never both come here. A second call
 *   then judges the lock by its age alone (isStale): once the left lock
 *   counts as old, both can remove, and the later one may meet a new lock.
 *   So one process must not take the same lock twice at the same time.
 */
async function clearLeft(fs: LockFs, lock: string): Promise<void> {
  const was = left.get(lock);
  if (was === undefined) return;
  left.delete(lock);
  try {
    const now = await readFile(lock, 'utf8');
    if (stillOurs(was, now)) await fs.remove(lock);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
    left.set(lock, was);
    throw error;
  }
}

/**
 * What: Runs one command and names, at its end, each lock it could not
 *   remove and that is still there.
 * Why: The next command may say that another run is at work; the user must
 *   be able to tell why, and which file it is.
 * Security/quality: Tries once more before it names a lock. Changes neither
 *   the result nor the error of the command.
 */
export async function namingLeftLocks<T>(name: (lock: string) => void, command: () => Promise<T>): Promise<T> {
  const mine = new Map<string, LockFs>();
  try {
    return await leftInCommand.run(mine, command);
  } finally {
    for (const [lock, fs] of mine) await clearLeft(fs, lock).catch(() => name(lock));
  }
}
