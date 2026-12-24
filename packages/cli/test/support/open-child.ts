/**
 * What: Child process for the "case open" stop tests: runs the command line
 *   as a user would and holds it for good at one chosen point – after the
 *   target is claimed, after the opening is recorded, or at a step of the
 *   move into the target ("move:<n>", or "move:<kind>" for the first step
 *   of a kind such as "rm", optionally ":<k>" to make the k-th
 *   removal of the taking back on a signal fail, and ":<fault>" after that
 *   for one of FAULTS) – after saying "at …" on standard output.
 * Why: A stop signal during "case open" must be tested on the real command,
 *   with its own clean-up steps and their order, at a known point.
 * Security/quality: Test fixture only, never part of the tool; the point is
 *   passed to run() as a hook, which the command line cannot reach.
 */
import type { MoveFs } from '../../src/ocflcase.ts';
import { run } from '../../src/run.ts';
import { FAULTS } from './faults.ts';
import { stepFs } from './stepfs.ts';

const [point, ...args] = process.argv.slice(2) as [string, ...string[]];
const move = /^move:(\d+|[a-z]+)(?::(\d+))?(?::([a-z]+))?$/u.exec(point);

const code = await run(args, process.env, { out: (t) => process.stdout.write(`${t}\n`), err: (t) => process.stderr.write(`${t}\n`) }, {
  ...(move === null ? {} : { moveFs: (FAULTS[move[3] ?? ''] ?? ((f: MoveFs) => f))(stepFs(/^\d+$/u.test(move[1] as string) ? Number(move[1]) : (move[1] as string), Number(move[2] ?? 0))) }),
  pause: async (p) => {
    if (p !== point) return;
    process.stdout.write(`at ${p}\n`);
    // Keep the process alive until the parent sends a signal.
    setInterval(() => undefined, 1000);
    await new Promise(() => undefined);
  },
});
process.stdout.write(`done ${code}\n`);
