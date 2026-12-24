/**
 * What: Child process for the rollback tests: moves a case in the folder
 *   layout into a target and stops for good at one chosen file system step
 *   of the move (see stepFs); optionally one removal of the taking back on
 *   a signal fails; with "after" as fifth argument the step is done before
 *   it holds, with "renumber" the file system gives renamed entries new
 *   numbers (see renumberingFs).
 * Why: Stop signals (Ctrl+C, kill) can only be tested in a process of
 *   their own; the parent sends the signal while the move waits at the
 *   step and then checks what is left.
 * Security/quality: Test fixture only, never part of the tool; the step is
 *   chosen through the command line of this fixture, not through any option
 *   or environment variable of the tool itself.
 */
import { writeSync } from 'node:fs';
import { importLegacyCase } from '../../src/ocflcase.ts';
import { renumberingFs, stepFs } from './stepfs.ts';

const [source, target, stopAt, failSyncAt, after] = process.argv.slice(2) as [string, string, string, string | undefined, string | undefined];

const steps = stepFs(/^\d+$/u.test(stopAt) ? Number(stopAt) : stopAt, failSyncAt === undefined ? 0 : Number(failSyncAt), after === 'after');
await importLegacyCase(source, target, {
  fs: after === 'renumber' ? renumberingFs(steps, true) : steps,
  // Entries left on a stop signal are written out, so the parent sees them.
  onStopLeft: (t, left, incomplete) => writeSync(2, `${incomplete ? `incomplete ${t}\n` : ''}${left.length > 0 ? `left in ${t}: ${left.join(', ')}\n` : ''}`),
});
process.stdout.write('done\n');
