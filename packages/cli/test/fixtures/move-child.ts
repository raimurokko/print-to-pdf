/**
 * What: Child process for the rollback tests: moves a case in the folder
 *   layout into a target and stops for good at one chosen file system step
 *   of the move, after saying "at <step>" on standard output.
 * Why: Stop signals (Ctrl+C, kill) can only be tested in a process of
 *   their own; the parent sends the signal while the move waits at the
 *   step and then checks what is left.
 * Security/quality: Test fixture only, never part of the tool; the step is
 *   chosen through the command line of this fixture, not through any option
 *   or environment variable of the tool itself.
 */
import { mkdir, rename, rm, rmdir, writeFile } from 'node:fs/promises';
import { importLegacyCase, type MoveFs } from '../../src/ocflcase.ts';

const [source, target, stopAt] = process.argv.slice(2) as [string, string, string];
const stop = Number(stopAt);
let n = 0;

/** Runs a step, or waits for good once the chosen step is reached. */
async function step<T>(name: string, run: () => Promise<T>): Promise<T> {
  n += 1;
  if (n === stop) {
    process.stdout.write(`at ${n} ${name}\n`);
    // Keep the process alive until the parent sends a signal.
    setInterval(() => undefined, 1000);
    await new Promise(() => undefined);
  }
  return run();
}

const fs: MoveFs = {
  mkdir: async (p, o) => step('mkdir', () => mkdir(p, o)),
  writeFile: async (p, d, o) => step('writeFile', () => writeFile(p, d, o)),
  rename: async (a, b) => step('rename', () => rename(a, b)),
  rm: async (p, o) => step('rm', () => rm(p, o)),
  rmdir: async (p) => step('rmdir', () => rmdir(p)),
};

await importLegacyCase(source, target, { fs });
process.stdout.write('done\n');
