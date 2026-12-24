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

import { rename, rm, writeFile } from 'node:fs/promises';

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
 * Security/quality: New files never replace an existing one ("wx").
 */
export const NODE_LOCK_FS: LockFs = {
  create: (path, text, mode) => writeFile(path, text, { flag: 'wx', mode }),
  rename: (from, to) => rename(from, to),
  remove: (path) => rm(path, { force: true }),
  wait: (ms) => new Promise((r) => setTimeout(r, ms)),
};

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
 *   the lock (see the module comment).
 */
export async function takeLock(fs: LockFs, lock: string, text: string, mode: number, isStale: (tries: number) => Promise<boolean>): Promise<void> {
  for (let tries = 0, busy = 0; ; tries += 1) {
    try {
      return await fs.create(lock, text, mode);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') {
        await waitOrThrow(fs, error, busy);
        busy += 1;
        continue;
      }
    }
    if (await isStale(tries)) {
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
 * What: Frees a lock this run holds.
 * Why: Always the last step, after the work is done or has failed.
 * Security/quality: Never throws: a lock that cannot be removed must not
 *   turn finished work into an error, nor hide an earlier error. It goes
 *   stale by the rules of its lock, and the next run then removes it or
 *   reports why it cannot.
 */
export async function freeLock(fs: LockFs, lock: string): Promise<void> {
  await whileBusy(fs, () => fs.remove(lock)).catch(() => undefined);
}
