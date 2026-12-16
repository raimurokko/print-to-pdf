/**
 * What: Child process for the rollback tests: moves a case in the folder
 *   layout into a target and stops for good at one chosen file system step
 *   of the move (see stepFs); optionally one removal of the taking back on
 *   a signal fails.
 * Why: Stop signals (Ctrl+C, kill) can only be tested in a process of
 *   their own; the parent sends the signal while the move waits at the
 *   step and then checks what is left.
 * Security/quality: Test fixture only, never part of the tool; the step is
 *   chosen through the command line of this fixture, not through any option
 *   or environment variable of the tool itself.
 */
import { importLegacyCase } from '../../src/ocflcase.ts';
import { stepFs } from './stepfs.ts';

const [source, target, stopAt, failSyncAt] = process.argv.slice(2) as [string, string, string, string | undefined];

await importLegacyCase(source, target, { fs: stepFs(Number(stopAt), failSyncAt === undefined ? 0 : Number(failSyncAt)) });
process.stdout.write('done\n');
