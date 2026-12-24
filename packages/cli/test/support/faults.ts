/**
 * What: File system steps with one lasting fault each, as drives show it
 *   that lose a reply, rename by copying, or number a second name anew.
 * Why: Such drives are not at hand in tests, and each of these faults can
 *   hide from a run what became of its own entry or of its marker.
 * Security/quality: Test fixture only, never part of the tool; passed in by
 *   code, never through an option or environment variable of the tool.
 */
import { type BigIntStats, cpSync, existsSync, mkdirSync, readdirSync, writeFileSync, writeSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import type { MoveFs } from '../../src/ocflcase.ts';

const MARK = '.incomplete';

/** An error with a file system code, as Node gives it. */
export function coded(code: string): NodeJS.ErrnoException {
  return Object.assign(new Error(`${code}: injected`), { code });
}

/** Whether a path is an entry of the target itself, not of the working folder. */
const inTarget = (path: string, name: string): boolean => basename(path) === name && !path.includes('.ptp-move-');

/** A missing marker cannot be made anew. */
export function noNewMarker(fs: MoveFs): MoveFs {
  return {
    ...fs,
    writeFileSync: () => {
      throw coded('EACCES');
    },
  };
}

/** Removing the target's marker goes through but always reports an error. */
export function lostMarkerReply(fs: MoveFs): MoveFs {
  return {
    ...fs,
    rm: async (p, o) => {
      await fs.rm(p, o);
      if (inTarget(p, MARK)) throw coded('EIO');
    },
    rmSync: (p, o) => {
      fs.rmSync(p, o);
      if (inTarget(p, MARK)) throw coded('EIO');
    },
  };
}

/**
 * A rename of "which" copies and stops half way with the given code: the
 * old entry is still whole; at the new name is an empty entry or, with
 * "part", a first part of the content.
 */
export function cutRename(fs: MoveFs, which: string, code: string, part: boolean): MoveFs {
  return {
    ...fs,
    rename: async (a, b) => {
      if (!inTarget(b, which)) return fs.rename(a, b);
      if ((await fs.lstat(a)).isDirectory()) {
        mkdirSync(b);
        const first = readdirSync(a).sort()[0] as string;
        if (part) cpSync(join(a, first), join(b, first), { recursive: true });
      } else writeFileSync(b, part ? '{' : '');
      throw coded(code);
    },
  };
}

/**
 * Placing the entry at "place" runs "make" instead of the step (a file's
 * link, a folder's rename) and answers with "code"; from then on "see" may
 * change what the new name shows, given what the run's own entry showed.
 */
export function answeringAt(fs: MoveFs, place: string, code: string, make: (from: string, to: string) => Promise<void>, see: (there: BigIntStats, own: BigIntStats) => void = () => undefined): MoveFs {
  let own: BigIntStats | undefined;
  const step = (real: MoveFs['link']): MoveFs['link'] => async (a, b) => {
    if (b !== place) return real(a, b);
    own = await fs.lstat(a);
    await make(a, b);
    throw coded(code);
  };
  const seen = (path: string, info: BigIntStats): BigIntStats => {
    if (path === place && own !== undefined) see(info, own);
    return info;
  };
  return { ...fs, link: step(fs.link), rename: step(fs.rename), lstat: async (p) => seen(p, await fs.lstat(p)), lstatSync: (p) => seen(p, fs.lstatSync(p)) };
}

/** The link to "which" goes through but reports the given code, and the new name shows a file number of its own. */
export function renumberedLink(fs: MoveFs, which: string, code: string): MoveFs {
  let linked = false;
  const seen = <T extends { ino: bigint }>(path: string, info: T): T => {
    if (linked && inTarget(path, which)) info.ino += 1n << 60n;
    return info;
  };
  return {
    ...fs,
    link: async (a, b) => {
      await fs.link(a, b);
      if (!inTarget(b, which)) return;
      linked = true;
      throw coded(code);
    },
    lstat: async (p) => seen(p, await fs.lstat(p)),
    lstatSync: (p) => seen(p, fs.lstatSync(p)),
  };
}

/** Says so on the error output if, on a stop signal, the working folder goes while the marker is missing. */
export function watchMarker(fs: MoveFs): MoveFs {
  return {
    ...fs,
    rmSync: (p, o) => {
      if (basename(p).startsWith('.ptp-move-') && !existsSync(join(dirname(p), MARK))) writeSync(2, 'taking back without a marker\n');
      fs.rmSync(p, o);
    },
  };
}

/** The faults child processes can be started with, by name. */
export const FAULTS: Readonly<Record<string, (fs: MoveFs) => MoveFs>> = {
  nomark: noNewMarker,
  lostmark: lostMarkerReply,
  cut: (fs) => cutRename(fs, 'ocfl', 'EIO', true),
  relink: (fs) => renumberedLink(fs, 'case.json', 'EIO'),
  watch: watchMarker,
};
