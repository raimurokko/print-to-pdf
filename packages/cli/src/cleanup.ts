/**
 * What: Removes registered folders of plain text when the process is
 *   stopped by a signal (Ctrl+C, terminal closed, kill).
 * Why: Opening, rekeying and capturing into an encrypted case briefly keep
 *   plain text in private working folders. Without this, a stop in the
 *   middle would leave that plain text behind for good.
 * Security/quality: Only folders this process created itself are
 *   registered; removal is synchronous because the process ends right
 *   after, and is repeated for a limited time until the folder is seen to be
 *   gone (see removeFolders). A normal end removes them through the
 *   callers' own clean-up, so registration is only a safety net. Further
 *   stop signals during the clean-up change nothing: it always runs to its
 *   end.
 */

import { lstatSync, rmSync } from 'node:fs';
import { rm } from 'node:fs/promises';

/** A folder to remove on a stop signal, and who is told if it stays. */
interface PlainFolder {
  readonly path: string;
  readonly stays: ((folder: string, error: unknown) => void) | undefined;
}

const steps = new Set<() => void>();
/** Folders go after all other steps: removing them can take long. */
const folders = new Set<PlainFolder>();
let installed = false;
let stopping = false;

/** Signals that end the process and the exit code each one gives. */
const SIGNALS: ReadonlyArray<[NodeJS.Signals, number]> = [
  ['SIGINT', 130],
  ['SIGTERM', 143],
  ['SIGHUP', 129],
];

/** How long removing is repeated after the first try of every folder. */
const REPEAT_MS = 5_000;
/** Pause between two rounds, so repeating does not keep the computer busy. */
const PAUSE_MS = 20;
/**
 * What: Gives the code of a system error, if it has one.
 * Why: Whatever was thrown is judged by its code alone, in one place.
 * Security/quality: Never throws; an unknown error gives nothing, which
 *   counts neither as gone nor as lasting.
 */
const codeOf = (error: unknown): unknown => (error as NodeJS.ErrnoException | undefined)?.code;

/**
 * What: Says whether a failure will not pass by itself: a read-only drive,
 *   or missing rights, except on Windows.
 * Why: Another try is then of no use, and the folder can be told at once. On
 *   Windows a file that another program has open for a moment, such as a
 *   virus scanner, can also be reported as missing rights.
 * Security/quality: When in doubt it is tried again; the time limit still
 *   ends that, and the folder is told then. Missing rights inside the folder
 *   can show as ENOTEMPTY and are told only after that time as well.
 */
function willLast(error: unknown): boolean {
  const code = codeOf(error);
  return code === 'EROFS' || (code === 'EACCES' && process.platform !== 'win32');
}

/**
 * What: Tries once to remove a folder and looks whether it is gone. Returns
 *   nothing if it is, otherwise the reason why it stays.
 * Why: The same folder may be being removed in the background already. The
 *   two get in each other's way: one can fail although the folder goes, or
 *   give up although files are left.
 * Security/quality: Only the look counts, never what the removal says, and
 *   only ENOENT means gone: if nobody can tell, the folder counts as left.
 *   A link in the folder's place is neither followed nor taken for gone.
 */
function tryToRemove(folder: string): unknown {
  let failure: unknown;
  try {
    rmSync(folder, { recursive: true, force: true });
  } catch (error) {
    failure = error;
  }
  try {
    lstatSync(folder);
  } catch (error) {
    if (codeOf(error) === 'ENOENT') return undefined;
    failure ??= error;
  }
  return failure ?? new Error('still there');
}

/**
 * What: Removes all registered folders, in rounds with short pauses, until
 *   each is gone, cannot be removed for a lasting reason, or the time is up;
 *   tells "stays" once about each folder that is left.
 * Why: A step of a background removal that had already begun goes on in
 *   another thread and can make a single try fail; a moment later it works.
 *   The pause blocks on purpose: nothing else of this process may go on.
 * Security/quality: No plain text stays in silence where someone is to be
 *   told. Rounds keep a folder that is stuck from holding up the others. The
 *   time starts after the first round, so removing much takes nothing away
 *   from repeating; it is one limit for all, and after it comes one last
 *   round, so this always ends.
 */
function removeFolders(): void {
  const pause = new Int32Array(new SharedArrayBuffer(4));
  let left = [...folders];
  let end = Number.POSITIVE_INFINITY;
  while (left.length > 0) {
    const last = performance.now() >= end;
    left = left.filter(({ path, stays }) => {
      const failure = tryToRemove(path);
      if (failure === undefined) return false;
      if (!last && !willLast(failure)) return true;
      try {
        stays?.(path, failure);
      } catch {
        // the other folders still have to go
      }
      return false;
    });
    if (end === Number.POSITIVE_INFINITY) end = performance.now() + REPEAT_MS;
    if (left.length > 0) Atomics.wait(pause, 0, 0, PAUSE_MS);
  }
}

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
  for (const task of [...steps, removeFolders]) {
    try {
      task();
    } catch {
      // nothing more can be done while the process ends
    }
  }
  process.exit(code);
}

/**
 * What: Registers a step or a folder in its group and, once, the signal
 *   handlers. Returns a function that takes the registration back.
 * Why: Both groups need the same handlers.
 * Security/quality: Without a registration the signals keep their usual
 *   effect; the handlers are never installed twice.
 */
function register<T>(group: Set<T>, item: T): () => void {
  group.add(item);
  if (!installed) {
    installed = true;
    for (const [signal, code] of SIGNALS) process.on(signal, () => stop(code));
  }
  return () => {
    group.delete(item);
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
 *   "stays" is told once if the folder cannot be removed (see
 *   removeFolders), always with an error as the reason; it must write
 *   synchronously, as the process ends right after.
 */
export function removeOnSignal(folder: string, stays?: (folder: string, error: unknown) => void): () => void {
  return register(folders, { path: folder, stays });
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
