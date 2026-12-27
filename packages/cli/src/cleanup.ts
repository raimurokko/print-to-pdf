/**
 * What: Removes registered folders of plain text when the process is
 *   stopped by a signal (Ctrl+C, terminal closed, kill).
 * Why: Opening, rekeying and capturing into an encrypted case briefly keep
 *   plain text in private working folders. Without this, a stop in the
 *   middle would leave that plain text behind for good.
 * Security/quality: Only folders this process created itself are
 *   registered; removal is synchronous because the process ends right
 *   after. A normal end removes them through the callers' own clean-up, so
 *   registration is only a safety net. Further stop signals during the
 *   clean-up change nothing: it always runs to its end.
 */

import { rmSync } from 'node:fs';
import { rm } from 'node:fs/promises';

const steps = new Set<() => void>();
/** Folders go after all other steps: removing them can take long. */
const folders = new Set<() => void>();
let installed = false;
let stopping = false;

/** Signals that end the process and the exit code each one gives. */
const SIGNALS: ReadonlyArray<[NodeJS.Signals, number]> = [
  ['SIGINT', 130],
  ['SIGTERM', 143],
  ['SIGHUP', 129],
];

/**
 * What: Ends the process after a stop signal: runs every registered step,
 *   then removes the registered folders, then exits.
 * Why: People press Ctrl+C more than once, and a terminal that closes sends
 *   signals of its own. If the second one ended the process, the plain text
 *   and key shares not yet removed would stay for good.
 * Security/quality: The handlers stay in place, so another signal of any
 *   of these kinds waits until the clean-up is done or does nothing. The
 *   steps come first because they take back key shares, which are few and
 *   open a case; a folder can hold thousands of files.
 */
function stop(code: number): void {
  if (stopping) return;
  stopping = true;
  for (const task of [...steps, ...folders]) {
    try {
      task();
    } catch {
      // nothing more can be done while the process ends
    }
  }
  process.exit(code);
}

/** Registers a step in one of the two groups and, once, the signal handlers. */
function register(group: Set<() => void>, task: () => void): () => void {
  group.add(task);
  if (!installed) {
    installed = true;
    for (const [signal, code] of SIGNALS) process.on(signal, () => stop(code));
  }
  return () => {
    group.delete(task);
  };
}

/**
 * What: Registers a synchronous clean-up step to run when the process is
 *   stopped by a signal, in the order of registration and before any folder
 *   is removed (see removeOnSignal).
 * Why: Some runs must take back more than one folder when stopped (a case
 *   move removes what it placed in the target and its marker).
 * Security/quality: Each step runs once and its errors are swallowed, so
 *   one failing step does not keep the others from running; the process
 *   then ends with the signal's usual exit code. Returns a function that
 *   unregisters the step once the caller has handled it.
 */
export function onSignal(task: () => void): () => void {
  return register(steps, task);
}

/**
 * What: Registers a folder for removal on a stop signal, after all steps.
 * Why: See the module comment.
 * Security/quality: Returns a function that unregisters the folder once
 *   the caller has handled it, so nothing is removed twice or by mistake.
 *   "stays" is told if the folder cannot be removed; it must write
 *   synchronously, as the process ends right after.
 */
export function removeOnSignal(folder: string, stays?: (folder: string, error: unknown) => void): () => void {
  return register(folders, () => {
    try {
      rmSync(folder, { recursive: true, force: true });
    } catch (error) {
      stays?.(folder, error);
    }
  });
}

/**
 * What: Removes a folder with plain text at the end of a run and calls
 *   "forget", which unregisters it (see removeOnSignal). If it cannot be
 *   removed, "stays" is told so, and the run goes on.
 * Why: When this fails the work itself has long ended, well or not. An
 *   error here would take the place of the result (where the key shares are,
 *   the fingerprint, a warning) or of the real reason of a failure.
 * Security/quality: Plain text that stays is never passed over in silence:
 *   without "stays" the error is thrown.
 */
export async function removePlain(folder: string, forget: () => void, stays: ((folder: string, error: unknown) => void) | undefined): Promise<void> {
  try {
    await rm(folder, { recursive: true, force: true });
  } catch (error) {
    if (stays === undefined) throw error;
    stays(folder, error);
  } finally {
    forget();
  }
}
