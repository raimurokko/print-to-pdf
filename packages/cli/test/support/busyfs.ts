/**
 * What: File steps around a lock that refuse chosen steps a number of times.
 * Why: The short refusals of Windows (EPERM, EBUSY) cannot be brought about
 *   on demand, and tests must cover them on every system.
 * Security/quality: Every step not refused is the real one, so what is left
 *   on disk can be checked. Pauses are counted, not waited, but each lets
 *   timers run once: a loop without an end would otherwise keep even the
 *   time limit of its test from firing. A refusal by the system itself is
 *   waited out here, so it never uses up the tries a test counts.
 */
import { after } from 'node:test';
import { setImmediate as turn, setTimeout as sleep } from 'node:timers/promises';
import { type LockFs, NODE_LOCK_FS } from '../../src/filelock.ts';

/** Longest time for a test of the lock steps alone; each normally takes well under a second. */
export const LOCK_TEST = { timeout: 15_000 };

/**
 * What: Removes a test file's folder after its last test, and ends the
 *   file some seconds later, should a try for a lock still go on.
 * Why: A time limit fails a test but does not stop what it started; a try
 *   without an end would keep the process, and so the whole run, for good.
 *   One hook does both: after a hook that throws, the hooks given later do
 *   not run, so a failed removal would otherwise leave no end in place.
 * Security/quality: The seconds only start once the removal is done or has
 *   failed; its error still fails the file. The timer alone keeps nothing
 *   alive, so a file whose work is done ends at once with its own result;
 *   only a file that still works is ended, as failed.
 */
export function cleanUpAndEnd(cleanUp: () => Promise<void>): void {
  after(async () => {
    try {
      await cleanUp();
    } finally {
      setTimeout(() => {
        process.stderr.write('A try for a lock never ended.\n');
        process.exit(1);
      }, 5_000).unref();
    }
  });
}

export type Step = 'create lock' | 'create tmp' | 'rename' | 'remove lock' | 'remove tmp';

/** Repeats a real step while the system itself refuses it, for up to five seconds. */
async function patient(step: () => Promise<void>): Promise<void> {
  for (let i = 0; ; i += 1) {
    try {
      return await step();
    } catch (error) {
      if (!['EPERM', 'EBUSY'].includes((error as NodeJS.ErrnoException).code ?? '') || i >= 100) throw error;
      await sleep(50);
    }
  }
}

/** The real steps, each waiting out refusals of the system itself; pauses of the run are not waited. */
export const PATIENT_FS: LockFs = {
  create: (path, text, mode) => patient(() => NODE_LOCK_FS.create(path, text, mode)),
  rename: (from, to) => patient(() => NODE_LOCK_FS.rename(from, to)),
  remove: (path) => patient(() => NODE_LOCK_FS.remove(path)),
  wait: async () => turn(),
};

/** Refuses each named step as often as given, with the given error code. */
export function refusing(code: string, times: Partial<Record<Step, number>>, onWait: () => Promise<void> = async () => undefined): { fs: LockFs; waits: () => number; waited: () => number } {
  const left = { ...times };
  let waits = 0;
  let waited = 0;
  const step = async (name: Step, real: () => Promise<void>): Promise<void> => {
    const n = left[name] ?? 0;
    if (n === 0) return real();
    left[name] = n - 1;
    throw Object.assign(new Error(`${code}: refused, ${name}`), { code });
  };
  const kind = (path: string): 'lock' | 'tmp' => (path.endsWith('.tmp') ? 'tmp' : 'lock');
  return {
    waits: () => waits,
    waited: () => waited,
    fs: {
      create: (path, text, mode) => step(`create ${kind(path)}`, () => PATIENT_FS.create(path, text, mode)),
      rename: (from, to) => step('rename', () => PATIENT_FS.rename(from, to)),
      remove: (path) => step(`remove ${kind(path)}`, () => PATIENT_FS.remove(path)),
      wait: async (ms) => {
        waits += 1;
        waited += ms;
        await turn();
        await onWait();
      },
    },
  };
}

/** Steps where the first try meets a lock that is gone right after; notes the pauses and removals that follow. */
export function vanishing(): { fs: LockFs; steps: string[] } {
  const steps: string[] = [];
  let tries = 0;
  return {
    steps,
    fs: {
      ...PATIENT_FS,
      create: async (path, text, mode) => {
        tries += 1;
        if (tries === 1) throw Object.assign(new Error('taken'), { code: 'EEXIST' });
        await PATIENT_FS.create(path, text, mode);
      },
      remove: async (path) => {
        steps.push('remove');
        await PATIENT_FS.remove(path);
      },
      wait: async () => {
        steps.push('wait');
        await turn();
      },
    },
  };
}
