/**
 * What: File steps around a lock that refuse chosen steps a number of times.
 * Why: The short refusals of Windows (EPERM, EBUSY) cannot be brought about
 *   on demand, and tests must cover them on every system.
 * Security/quality: Every step not refused is the real one, so what is left
 *   on disk can be checked. Pauses are counted, not waited.
 */
import { type LockFs, NODE_LOCK_FS } from '../../src/filelock.ts';

export type Step = 'create lock' | 'create tmp' | 'rename' | 'remove lock' | 'remove tmp';

/** Refuses each named step as often as given, with the given error code. */
export function refusing(code: string, times: Partial<Record<Step, number>>, onWait: () => Promise<void> = async () => undefined): { fs: LockFs; waits: () => number } {
  const left = { ...times };
  let waits = 0;
  const step = async (name: Step, real: () => Promise<void>): Promise<void> => {
    const n = left[name] ?? 0;
    if (n === 0) return real();
    left[name] = n - 1;
    throw Object.assign(new Error(`${code}: refused, ${name}`), { code });
  };
  const kind = (path: string): 'lock' | 'tmp' => (path.endsWith('.tmp') ? 'tmp' : 'lock');
  return {
    waits: () => waits,
    fs: {
      create: (path, text, mode) => step(`create ${kind(path)}`, () => NODE_LOCK_FS.create(path, text, mode)),
      rename: (from, to) => step('rename', () => NODE_LOCK_FS.rename(from, to)),
      remove: (path) => step(`remove ${kind(path)}`, () => NODE_LOCK_FS.remove(path)),
      wait: async () => {
        waits += 1;
        await onWait();
      },
    },
  };
}
