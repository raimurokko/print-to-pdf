/**
 * What: Drives that behave unlike the one the tests run on, for a run in a
 *   worker or in a process of its own: one without hard links where the
 *   system keeps a "._" file beside every file and folder (a Mac writing to
 *   FAT or exFAT), one that numbers a file only with its first content, and
 *   one where removing a folder also removes a link to a folder (Windows).
 * Why: Placing a case and taking it back must work there, too, and no system
 *   the tests run on has such a drive at hand.
 * Security/quality: Test fixture only, never part of the tool; loaded by
 *   placerun.ts alone. Replaces functions for this worker or process only;
 *   the real ones still do the work, and only below the folders named.
 */
import fs, { type BigIntStats, lstatSync, statSync, unlinkSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { basename, dirname, join, sep } from 'node:path';
import type { MoveFs } from '../../src/ocflcase.ts';

/** Start of the name of a "._" file. */
const BESIDE = '._';

/** A drive on which a Mac keeps "._" files. */
export interface MacDrive {
  /** Everything at and below these paths lies on the drive. */
  readonly roots: readonly string[];
  /** Whether a "._" file goes along when its entry is renamed. */
  readonly along: boolean;
}

/**
 * What: Makes the synchronous file steps behave as on such a drive: each new
 *   file or folder gets a "._" file, which goes with it when it is removed
 *   and, if "along" says so, when it is renamed (then also over one that is
 *   there already); hard links are refused.
 * Why: The tool builds a case partly without its replaceable steps, so the
 *   drive has to be the same for every step.
 * Security/quality: All steps of the tool in the target are synchronous, so
 *   none gets past this. A "._" file gets no "._" file of its own.
 */
export function macDrive({ roots, along }: MacDrive): void {
  const real = { ...fs };
  const on = (path: unknown): path is string => typeof path === 'string' && !basename(path).startsWith(BESIDE) && roots.some((r) => path === r || path.startsWith(`${r}${sep}`));
  const beside = (path: string): string => join(dirname(path), `${BESIDE}${basename(path)}`);
  const made = (path: string): void => {
    if (!real.existsSync(beside(path))) real.writeFileSync(beside(path), `beside ${basename(path)}`);
  };
  const gone = (path: string): void => {
    if (!real.existsSync(path)) real.rmSync(beside(path), { force: true });
  };
  /** A step that takes one path and does something about it afterwards. */
  const then = <A extends unknown[], R>(step: (...args: A) => R, next: (path: string) => void) => (...args: A): R => {
    const result = step(...args);
    if (on(args[0])) next(args[0]);
    return result;
  };
  Object.assign(fs, {
    writeFileSync: then(real.writeFileSync, made),
    openSync: (...args: Parameters<typeof real.openSync>) => {
      const handle = real.openSync(...args);
      if (on(args[0]) && /[wa]/u.test(String(args[1] ?? 'r'))) made(args[0]);
      return handle;
    },
    mkdirSync: (path: string, options?: fs.MakeDirectoryOptions) => {
      const missing: string[] = [];
      for (let at = path; !real.existsSync(at) && dirname(at) !== at; at = dirname(at)) missing.push(join(at));
      const result = real.mkdirSync(path, options);
      for (const folder of missing) if (on(folder)) made(folder);
      return result;
    },
    unlinkSync: then(real.unlinkSync, gone),
    rmdirSync: then(real.rmdirSync, gone),
    rmSync: then(real.rmSync, gone),
    linkSync: (from: string, to: string) => {
      if (on(to)) throw Object.assign(new Error(`ENOTSUP: injected, link '${from}' -> '${to}'`), { code: 'ENOTSUP', path: from, dest: to });
      real.linkSync(from, to);
    },
    renameSync: (from: string, to: string) => {
      real.renameSync(from, to);
      if (along && on(from) && real.existsSync(beside(from))) real.renameSync(beside(from), beside(to));
    },
  });
  syncBuiltinESMExports();
}

/**
 * What: The steps on a drive where an empty file has another number than the
 *   same file once it has content.
 * Why: FAT and exFAT number a file by where its content starts. A run that
 *   knows its file only by the first number does not know it again.
 * Security/quality: Only the number that is reported changes; the size tells
 *   which one, as on such a drive.
 */
export function numberedLate(steps: MoveFs): MoveFs {
  const seen = <T>(info: T): T => {
    const now = info as BigIntStats;
    // Set on the object itself, so its methods (isDirectory) stay.
    if (typeof now.size === 'bigint' && now.size === 0n && now.isFile()) now.ino += 1n << 60n;
    return info;
  };
  const { fstatSync } = fs;
  Object.assign(fs, { fstatSync: (...args: Parameters<typeof fstatSync>) => seen(fstatSync(...args)) });
  syncBuiltinESMExports();
  return { ...steps, lstat: async (path) => seen(await steps.lstat(path)), lstatSync: (path) => seen(steps.lstatSync(path)) };
}

/**
 * What: The given file steps, but removing a folder (rmdir, at once or in the
 *   background) also removes a link to a folder: the link itself, never what
 *   it leads to. Anything else is left to the real step.
 * Why: Windows does this, while macOS and Linux refuse it with ENOTDIR. A run
 *   that relies on that refusal deletes a link someone else has put in the
 *   place of its folder, and this must show on every system.
 * Security/quality: Looks at the entry right before the step, without
 *   following it, as Windows does; so a link is only spared if the tool
 *   itself does not ask for its removal.
 */
export function removingLinks(steps: MoveFs): MoveFs {
  const isFolderLink = (path: string): boolean => lstatSync(path, { throwIfNoEntry: false })?.isSymbolicLink() === true && statSync(path, { throwIfNoEntry: false })?.isDirectory() === true;
  return {
    ...steps,
    rmdir: async (path) => (isFolderLink(path) ? unlinkSync(path) : steps.rmdir(path)),
    rmdirSync: (path) => (isFolderLink(path) ? unlinkSync(path) : steps.rmdirSync(path)),
  };
}
