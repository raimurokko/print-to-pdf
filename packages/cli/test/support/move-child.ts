/**
 * What: Child process for the rollback tests: moves a case in the folder
 *   layout into a target and stops for good at one chosen file system step
 *   of the move (see stepFs); optionally one removal of the taking back on
 *   a signal fails; with "after" as fifth argument the step is done before
 *   it holds, with "renumber" the file system gives renamed entries new
 *   numbers (see renumberingFs), with "unread" the placed case.json cannot
 *   be read while taking back, with the name of a fault that fault is on (see faultNamed).
 * Why: Stop signals (Ctrl+C, kill) can only be tested in a process of
 *   their own; the parent sends the signal while the move waits at the
 *   step and then checks what is left.
 * Security/quality: Test fixture only, never part of the tool; the step is
 *   chosen through the command line of this fixture, not through any option
 *   or environment variable of the tool itself.
 */
import { writeSync } from 'node:fs';
import { join } from 'node:path';
import { importLegacyCase, type MoveFs } from '../../src/ocflcase.ts';
import { faultNamed } from './faults.ts';
import { renumberingFs, stepFs } from './stepfs.ts';

const [source, target, stopAt, failSyncAt, after] = process.argv.slice(2) as [string, string, string, string | undefined, string | undefined];

let seen = 0;
const steps = stepFs(/^\d+$/u.test(stopAt) ? Number(stopAt) : stopAt, failSyncAt === undefined ? 0 : Number(failSyncAt), after === 'after');
const unread: MoveFs = {
  ...steps,
  lstatSync: (p) => {
    // Read once right after it is placed; from then on it fails.
    if (p === join(target, 'case.json') && (seen += 1) > 1) throw Object.assign(new Error('EIO: injected'), { code: 'EIO' });
    return steps.lstatSync(p);
  },
};
await importLegacyCase(source, target, {
  fs: after === 'renumber' ? renumberingFs(steps, true) : after === 'unread' ? unread : faultNamed(after === 'after' ? undefined : after)(steps),
  // Entries left on a stop signal are written out, so the parent sees them.
  onStopLeft: (t, left, incomplete, marker) => writeSync(2, `${marker === 'there' ? '' : marker === 'missing' ? `unmarked ${t}\n` : `marker unknown ${t}\n`}${incomplete ? `incomplete ${t}\n` : ''}${left.length > 0 ? `left in ${t}: ${left.join(', ')}\n` : ''}`),
});
process.stdout.write('done\n');
