/**
 * What: File system steps with one lasting fault each, as drives show it
 *   that lose a reply, rename by copying, or number a second name anew.
 * Why: Such drives are not at hand in tests, and each of these faults can
 *   hide from a run what became of its own entry or of its marker.
 * Security/quality: Test fixture only, never part of the tool; passed in by
 *   code, never through an option or environment variable of the tool.
 */
import { appendFileSync, type BigIntStats, chmodSync, cpSync, existsSync, mkdirSync, readdirSync, rmSync, writeFileSync, writeSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import type { MoveFs } from '../../src/ocflcase.ts';

const MARK = '.incomplete';
/** What leftThenStuck adds to the file it changes. */
export const CHANGED = 'changed by someone else';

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

/**
 * What: Runs "act" on the target right after the run has removed its
 *   working folder there, both on an error and on a stop signal.
 * Why: The marker is looked at before that and again at the end; only a
 *   change in between shows that the second look really happens and that
 *   its answer, not the first one, is what the user is told.
 * Security/quality: Acts only on the parent of a working folder with the
 *   run's own prefix, so only on a test's target.
 */
function onceWorkGoes(fs: MoveFs, act: (target: string) => void): MoveFs {
  const then = (p: string): void => {
    if (basename(p).startsWith('.ptp-move-')) act(dirname(p));
  };
  return {
    ...fs,
    rm: async (p, o) => {
      await fs.rm(p, o);
      then(p);
    },
    rmSync: (p, o) => {
      fs.rmSync(p, o);
      then(p);
    },
  };
}

/** The target cannot be read any more once the working folder is gone; the test gives the rights back. */
export function lockedLate(fs: MoveFs): MoveFs {
  return onceWorkGoes(fs, (target) => chmodSync(target, 0));
}

/** Someone removes the target's marker once the working folder is gone. */
function markerGoneLate(fs: MoveFs): MoveFs {
  return onceWorkGoes(fs, (target) => rmSync(join(target, MARK)));
}

/** On a stop signal the target cannot be read any more right before the working folder goes; the test gives the rights back. */
function lockedEarly(fs: MoveFs): MoveFs {
  return {
    ...fs,
    rmSync: (p, o) => {
      if (basename(p).startsWith('.ptp-move-')) chmodSync(dirname(p), 0);
      fs.rmSync(p, o);
    },
  };
}

/**
 * What: On a stop signal, the file placed first has been changed, and the
 *   file placed second cannot be removed.
 * Why: So taking back has already left an entry when a step of it fails.
 *   Entries are taken back in the order they were placed, and that order
 *   is up to the file system; it is noted here, not assumed.
 * Security/quality: The change is a real one, on the test's target only;
 *   only the refused removal is injected.
 */
function leftThenStuck(fs: MoveFs): MoveFs {
  const files: string[] = [];
  const changing = onceWorkGoes(fs, () => appendFileSync(files[0] as string, CHANGED));
  return {
    ...changing,
    link: async (a, b) => {
      await fs.link(a, b);
      files.push(b);
    },
    unlinkSync: (p) => {
      if (p === files[1]) throw coded('EBUSY');
      fs.unlinkSync(p);
    },
  };
}

/** The faults child processes can be started with, by name. */
const FAULTS: Readonly<Record<string, (fs: MoveFs) => MoveFs>> = {
  nomark: noNewMarker,
  lostmark: lostMarkerReply,
  cut: (fs) => cutRename(fs, 'ocfl', 'EIO', true),
  relink: (fs) => renumberedLink(fs, 'case.json', 'EIO'),
  watch: watchMarker,
  lockearly: lockedEarly,
  locklate: lockedLate,
  gonelate: markerGoneLate,
  leftstuck: leftThenStuck,
};

/** The fault of that name, or none without a name; an unknown name throws, so no test passes because its fault was never on. */
export function faultNamed(name: string | undefined): (fs: MoveFs) => MoveFs {
  if (name === undefined || name === '') return (fs) => fs;
  const fault = FAULTS[name];
  if (fault === undefined) throw new Error(`no fault named ${name}`);
  return fault;
}
