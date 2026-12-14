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

const folders = new Set<string>();
let installed = false;

/** Signals that end the process and the exit code each one gives. */
const SIGNALS: ReadonlyArray<[NodeJS.Signals, number]> = [
  ['SIGINT', 130],
  ['SIGTERM', 143],
  ['SIGHUP', 129],
];

/**
 * What: Registers a folder for removal on a stop signal.
 * Why: See the module comment.
 * Security/quality: Returns a function that unregisters the folder once
 *   the caller has handled it, so nothing is removed twice or by mistake.
 */
export function removeOnSignal(folder: string): () => void {
  folders.add(folder);
  if (!installed) {
    installed = true;
    for (const [signal, code] of SIGNALS) {
      process.once(signal, () => {
        for (const f of folders) {
          try {
            rmSync(f, { recursive: true, force: true });
          } catch {
            // nothing more can be done while the process ends
          }
        }
        process.exit(code);
      });
    }
  }
  return () => {
    folders.delete(folder);
  };
}
