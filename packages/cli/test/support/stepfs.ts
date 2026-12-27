/**
 * What: File system steps for child processes in tests: a move holds for
 *   good at one chosen step (after saying "at <step>" on standard output),
 *   and one removal of the taking back on a signal can be made to fail.
 * Why: Stop signals during a move, and a failing step of taking back on a
 *   signal, can only be tested in a process of their own.
 * Security/quality: Test fixture only, never part of the tool; passed in by
 *   code, never through an option or environment variable of the tool.
 */
import { lstatSync, openSync, readdirSync, rmdirSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { link, lstat, mkdir, readdir, rename, rm, rmdir, unlink, utimes, writeFile } from 'node:fs/promises';
import { sep } from 'node:path';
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
    writeFile: async (p, d, o) => step('writeFile', () => writeWholeSecond(p, d, o)),
    rename: async (a, b) => step('rename', () => rename(a, b)),
    link: async (a, b) => step('link', () => link(a, b)),
    rm: async (p, o) => step('rm', () => rm(p, o)),
    rmdir: async (p) => step('rmdir', () => rmdir(p)),
    unlink: async (p) => step('unlink', () => unlink(p)),
    lstat: async (p) => lstat(p, { bigint: true }),
    readdir: async (p) => readdir(p),
    rmSync: (p, o) => syncStep(() => rmSync(p, o)),
    rmdirSync: (p) => syncStep(() => rmdirSync(p)),
    unlinkSync: (p) => syncStep(() => unlinkSync(p)),
    lstatSync: (p) => lstatSync(p, { bigint: true }),
    readdirSync: (p) => readdirSync(p),
    writeFileSync: (p, d, o) => writeFileSync(p, d, o),
    createSync: (p, mode) => openSync(p, 'wx+', mode),
    fillSync: (_p, handle, d) => writeFileSync(handle, d),
  };
}

/**
 * Writes a file and sets its change time to a whole second, which a test
 * can later set back exactly (a fraction of a second cannot be, on every
 * system); then only the status change time shows a change.
 */
export async function writeWholeSecond(path: string, data: string | Uint8Array, options: { flag: string; mode: number }): Promise<void> {
  await writeFile(path, data, options);
  const second = Math.floor(Date.now() / 1000) - 5;
  await utimes(path, second, second);
}

/**
 * The same steps on a file system like FAT on Windows: no hard links, and
 * an entry gets a new file number when it is renamed (with "deep" the
 * entries in a renamed folder, too).
 */
export function renumberingFs(fs: MoveFs, deep: boolean): MoveFs {
  const renamed = new Set<string>();
  const seen = <T extends { ino: bigint }>(path: string, info: T): T => {
    const moved = renamed.has(path) || (deep && [...renamed].some((r) => path.startsWith(`${r}${sep}`)));
    // Set on the object itself, so its methods (isDirectory) stay.
    if (moved) info.ino += 1n << 60n;
    return info;
  };
  return {
    ...fs,
    link: async () => Promise.reject(Object.assign(new Error('EISDIR: injected'), { code: 'EISDIR' })),
    rename: async (a, b) => {
      await fs.rename(a, b);
      renamed.add(b);
    },
    lstat: async (path) => seen(path, await fs.lstat(path)),
    lstatSync: (path) => seen(path, fs.lstatSync(path)),
  };
}
