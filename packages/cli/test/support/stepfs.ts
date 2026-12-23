/**
 * What: File system steps for child processes in tests: a move holds for
 *   good at one chosen step (after saying "at <step>" on standard output),
 *   and one removal of the taking back on a signal can be made to fail.
 * Why: Stop signals during a move, and a failing step of taking back on a
 *   signal, can only be tested in a process of their own.
 * Security/quality: Test fixture only, never part of the tool; passed in by
 *   code, never through an option or environment variable of the tool.
 */
import { lstatSync, readdirSync, rmdirSync, rmSync, unlinkSync } from 'node:fs';
import { link, lstat, mkdir, readdir, rename, rm, rmdir, unlink, writeFile } from 'node:fs/promises';
import type { MoveFs } from '../../src/ocflcase.ts';

/**
 * Steps that stop at step number "stop" (0: never) and fail synchronous
 * removal number "failSync" (0: never). With "after", the step is done on
 * disk first and then holds before it returns: the moment between a move
 * that went through and the run learning so. "stop" may also name a kind
 * of step: the first step of that kind holds.
 */
export function stepFs(stop: number | string, failSync: number, after = false): MoveFs {
  let n = 0;
  let syncSteps = 0;
  const step = async <T>(name: string, run: () => Promise<T>): Promise<T> => {
    n += 1;
    // A number is the step's place in the run; a name is the first step of
    // that kind (for example "rm": the working folder, once all is placed).
    if (n === stop || name === stop) {
      stop = -1;
      if (after) await run();
      process.stdout.write(`at ${n} ${name}\n`);
      // Keep the process alive until the parent sends a signal.
      setInterval(() => undefined, 1000);
      await new Promise(() => undefined);
    }
    return run();
  };
  const syncStep = (run: () => void): void => {
    syncSteps += 1;
    if (syncSteps === failSync) throw new Error('EBUSY: injected');
    run();
  };
  return {
    mkdir: async (p, o) => step('mkdir', async () => void (await mkdir(p, o))),
    writeFile: async (p, d, o) => step('writeFile', () => writeFile(p, d, o)),
    rename: async (a, b) => step('rename', () => rename(a, b)),
    link: async (a, b) => step('link', () => link(a, b)),
    rm: async (p, o) => step('rm', () => rm(p, o)),
    rmdir: async (p) => step('rmdir', () => rmdir(p)),
    unlink: async (p) => step('unlink', () => unlink(p)),
    lstat: async (p) => lstat(p),
    readdir: async (p) => readdir(p),
    rmSync: (p, o) => syncStep(() => rmSync(p, o)),
    rmdirSync: (p) => syncStep(() => rmdirSync(p)),
    unlinkSync: (p) => syncStep(() => unlinkSync(p)),
    lstatSync: (p) => lstatSync(p),
    readdirSync: (p) => readdirSync(p),
  };
}
