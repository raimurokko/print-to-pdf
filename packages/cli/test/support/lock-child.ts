/**
 * What: Child process for the case lock tests: takes the lock of a case
 *   folder and holds it for good, after saying "at lock" on standard output.
 * Why: A stop signal while a run holds the lock can only be tested in a
 *   process of its own.
 * Security/quality: Test fixture only, never part of the tool.
 */
import { withCaseLock } from '../../src/casejournal.ts';

const [dir] = process.argv.slice(2) as [string];

await withCaseLock(dir, async () => {
  process.stdout.write('at lock\n');
  // Keep the process alive until the parent sends a signal.
  setInterval(() => undefined, 1000);
  await new Promise(() => undefined);
});
