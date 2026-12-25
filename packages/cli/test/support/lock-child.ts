/**
 * What: Child process for the case lock tests: takes the lock of a case
 *   folder and holds it for good, after saying "at lock" on standard output.
 *   With "freeing" as second argument the work ends at once, but the lock
 *   cannot be removed; "at lock" is said while the run waits to free it.
 * Why: A stop signal while a run holds the lock can only be tested in a
 *   process of its own.
 * Security/quality: Test fixture only, never part of the tool.
 */
import { withCaseLock } from '../../src/casejournal.ts';
import { NODE_LOCK_FS } from '../../src/filelock.ts';

const [dir, mode] = process.argv.slice(2) as [string, string | undefined];

if (mode === 'freeing') {
  setInterval(() => undefined, 1000);
  await withCaseLock(dir, async () => undefined, {
    ...NODE_LOCK_FS,
    remove: async () => {
      throw Object.assign(new Error('refused'), { code: 'EPERM' });
    },
    wait: async () => {
      process.stdout.write('at lock\n');
      await new Promise(() => undefined);
    },
  });
}

await withCaseLock(dir, async () => {
  process.stdout.write('at lock\n');
  // Keep the process alive until the parent sends a signal.
  setInterval(() => undefined, 1000);
  await new Promise(() => undefined);
});
