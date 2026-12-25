/**
 * What: Removes registered folders of plain text when the process is
 *   stopped by a signal (Ctrl+C, terminal closed, kill).
 * Why: Opening, rekeying and capturing into an encrypted case briefly keep
 *   plain text in private working folders. Without this, a stop in the
 *   middle would leave that plain text behind for good.
 * Security/quality: Only folders this process created itself are
 *   registered; removal is synchronous because the process ends right
 *   after. A normal end removes them through the callers' own clean-up, so
 *   registration is only a safety net.
 */

import { rmSync } from 'node:fs';

const tasks = new Set<() => void>();
let installed = false;

/** Signals that end the process and the exit code each one gives. */
const SIGNALS: ReadonlyArray<[NodeJS.Signals, number]> = [
  ['SIGINT', 130],
  ['SIGTERM', 143],
  ['SIGHUP', 129],
];

/**
 * What: Registers a synchronous clean-up step to run when the process is
 *   stopped by a signal, in the order of registration.
 * Why: Some runs must take back more than one folder when stopped (a case
 *   move removes what it placed in the target and its marker).
 * Security/quality: Each step runs once and its errors are swallowed, so
 *   one failing step does not keep the others from running; the process
 *   then ends with the signal's usual exit code. Returns a function that
 *   unregisters the step once the caller has handled it.
 */
export function onSignal(task: () => void): () => void {
  tasks.add(task);
  if (!installed) {
    installed = true;
    for (const [signal, code] of SIGNALS) {
      process.once(signal, () => {
        for (const t of tasks) {
          try {
            t();
          } catch {
            // nothing more can be done while the process ends
          }
        }
        process.exit(code);
      });
    }
  }
  return () => {
    tasks.delete(task);
  };
}

/**
 * What: Registers a folder for removal on a stop signal.
 * Why: See the module comment.
 * Security/quality: Returns a function that unregisters the folder once
 *   the caller has handled it, so nothing is removed twice or by mistake.
 */
export function removeOnSignal(folder: string): () => void {
  return onSignal(() => rmSync(folder, { recursive: true, force: true }));
}
