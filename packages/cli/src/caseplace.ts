/**
 * What: Placing a finished case into its target: claiming the target with
 *   the ".incomplete" marker, building the case in a hidden working folder
 *   inside it, moving the entries up, and taking everything back on an
 *   error or a stop signal.
 * Why: Opening, moving, encrypting and rekeying a case all end with the
 *   same step. A case must appear in one moment, whole, or not at all, and
 *   that is hard enough to be written once.
 * Security/quality:
 *   - The case counts from the moment the marker is gone; before it, every
 *     command refuses the folder, and everything can be taken back.
 *   - Taking back removes only what the run provably made (see MoveJournal);
 *     anything else stays and is named.
 *   - Key shares never lie in the working folder: they go straight into the
 *     folder the user chose, and go again if the case is not placed.
 */

import { randomUUID } from 'node:crypto';
import { type BigIntStats, chmodSync, closeSync, fchmodSync, fstatSync, linkSync, lstatSync, mkdirSync, openSync, readdirSync, renameSync, rmdirSync, rmSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { lstat, readdir, stat } from 'node:fs/promises';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { CaseError } from './caseformat.ts';
import { onSignal } from './cleanup.ts';

/** Marker of a case still being written; every command refuses such a case. */
export const INCOMPLETE_MARK = '.incomplete';
/** Name start of the working folder of a move or opening inside the target. */
export const MOVE_PREFIX = '.ptp-move-';

/**
 * What: Entries an operating system or a volume makes by itself (Finder
 *   and Spotlight data, the volume's recycle bin, file system repair
 *   folders, Windows thumbnails); only these may already be in the target
 *   of a move or an opening.
 * Why: A new disk image or a folder opened in a file manager holds them
 *   before the user put anything there; refusing them would make such
 *   targets unusable.
 * Security/quality: The list is closed and exact; anything else, hidden
 *   entries such as ".env" or ".git" included, refuses the target, so
 *   nothing of the user's ends up in an evidence folder.
 */
export const SYSTEM_ENTRIES: ReadonlySet<string> = new Set(['.DS_Store', '.fseventsd', '.Spotlight-V100', '.Trashes', '.TemporaryItems', '.DocumentRevisions-V100', '.apdisk', '.VolumeIcon.icns', '.com.apple.timemachine.donotpresent', 'lost+found', 'System Volume Information', '$RECYCLE.BIN', 'desktop.ini', 'Thumbs.db']);
/**
 * What: Name of the working folder of a move or an opening: the prefix and
 *   a random UUID.
 * Why: Only a folder with exactly this name (and its inner marker, see
 *   isLeftWorkFolder) is ever cleared as left behind.
 * Security/quality: A user's folder such as ".ptp-move-notes" never
 *   matches, so it is never deleted.
 */
const WORK_FOLDER = /^\.ptp-move-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;

/**
 * What: Checks the target of a move or an opening without changing it: a
 *   new folder, or an existing one (also through a link) that holds only
 *   entries the system makes by itself (SYSTEM_ENTRIES, AppleDouble "._"
 *   files) or working folders this tool left behind.
 * Why: One rule, checked before anything is written, so a run is not
 *   refused halfway; the root of a volume (a disk image for an opened copy)
 *   and a linked evidence folder are valid targets.
 * Security/quality: A marker of another run (or of one ended hard)
 *   refuses the target as incomplete; a file, a broken link, a target
 *   named like a working folder, or any other entry (hidden ones such as
 *   ".env" or ".git" included) refuse the target with "exists".
 */
export async function checkCaseTarget(target: string): Promise<void> {
  if (basename(target).startsWith(MOVE_PREFIX)) throw new CaseError('exists', target);
  const link = await lstat(target).catch(() => undefined);
  if (link === undefined) return;
  const info = await stat(target).catch(() => undefined);
  if (info?.isDirectory() !== true) throw new CaseError('exists', target);
  for (const n of await readdir(target)) {
    // A marker means another run is writing here, or one was ended hard;
    // the user is told which folder it is.
    if (n === INCOMPLETE_MARK) throw new CaseError('incomplete', target);
    if (SYSTEM_ENTRIES.has(n) || n.startsWith('._')) continue;
    if (WORK_FOLDER.test(n) && (await isLeftWorkFolder(join(target, n)))) continue;
    throw new CaseError('exists', target);
  }
}

/**
 * What: Refuses a case folder that carries the ".incomplete" marker.
 * Why: While a case is being placed, or after a run was ended hard, all its
 *   files may be there already and it would pass for a whole case.
 * Security/quality: Anything with that name counts (lstat, no link is
 *   followed); a marker that cannot be looked at does not refuse, as the
 *   case itself cannot be read then either.
 */
export async function refuseIncomplete(dir: string): Promise<void> {
  if ((await lstat(join(dir, INCOMPLETE_MARK)).catch(() => undefined)) !== undefined) throw new CaseError('incomplete', dir);
}

/**
 * What: Tells whether an entry is a working folder this tool left: a real
 *   folder (not a link) with the UUID name and its ".incomplete" marker.
 * Why: Only such folders may be cleared; anything else could be the user's.
 * Security/quality: lstat, so a link is never followed or taken for one.
 */
async function isLeftWorkFolder(path: string): Promise<boolean> {
  const info = await lstat(path).catch(() => undefined);
  if (info?.isDirectory() !== true) return false;
  return (await lstat(join(path, INCOMPLETE_MARK)).catch(() => undefined))?.isFile() === true;
}

/**
 * What: Removes a working folder a run left behind; its own marker goes last.
 * Why: If removing fails half way, the next run must still know the folder
 *   for a left one instead of keeping its rest in the new case unseen.
 * Security/quality: Only for folders isLeftWorkFolder knows. Links in it are
 *   removed, not followed.
 */
async function clearWorkFolder(path: string, fs: MoveFs): Promise<void> {
  for (const name of await fs.readdir(path)) if (name !== INCOMPLETE_MARK && name !== `${COMPANION}${INCOMPLETE_MARK}`) await fs.rm(join(path, name), { recursive: true, force: true });
  await fs.rm(path, { recursive: true, force: true });
}

/**
 * What: The file system steps a move or an opening takes in its target:
 *   making folders, writing the markers and the first files, moving entries
 *   up, and removing the working folder, the marker and folders it made
 *   (also when a failed run takes its work back).
 * Why: Tests replace single steps with failing ones to show that a run
 *   which fails at any of these steps takes back what it did.
 * Security/quality: Only code can pass another set (arguments of the
 *   functions here and of those that place a case); no command-line option or environment
 *   variable reaches it, so no one can make a run fail on purpose from
 *   outside.
 */
export interface MoveFs {
  /** Makes one folder; fails (EEXIST) if the name is taken. */
  mkdir(path: string, options: { mode?: number }): Promise<void>;
  writeFile(path: string, data: string | Uint8Array, options: { flag: string; mode: number }): Promise<void>;
  rename(from: string, to: string): Promise<void>;
  /** A second name for a file; fails (EEXIST) if the new name is taken. */
  link(from: string, to: string): Promise<void>;
  rm(path: string, options: { recursive?: boolean; force?: boolean }): Promise<void>;
  rmdir(path: string): Promise<void>;
  unlink(path: string): Promise<void>;
  /** Exact numbers (bigint): on Windows file numbers go beyond what a plain number holds. */
  lstat(path: string): Promise<BigIntStats>;
  readdir(path: string): Promise<string[]>;
  /** The same steps, synchronous, for taking back on a stop signal. */
  rmSync(path: string, options: { recursive?: boolean; force?: boolean }): void;
  rmdirSync(path: string): void;
  unlinkSync(path: string): void;
  lstatSync(path: string): BigIntStats;
  /** Makes a file; fails with EEXIST if the name is taken, also by a link. */
  writeFileSync(path: string, data: string, options: { flag: 'wx'; mode: number }): void;
  /** Makes an empty file like writeFileSync and leaves it open; returns its handle. */
  createSync(path: string, mode: number): number;
  /** Fills the file behind a handle; the path only names it. */
  fillSync(path: string, handle: number, data: string): void;
  readdirSync(path: string): string[];
}

/**
 * What: The real file system steps (see MoveFs).
 * Why: The default for every run; only tests pass another set.
 * Security/quality: Every step that changes the target runs synchronously
 *   (each is one quick call), so none is ever half done in the background
 *   when a stop signal is handled: the signal step sees what happened, and
 *   nothing appears after it has taken back. Reading stays asynchronous.
 */
export const NODE_MOVE_FS: MoveFs = {
  mkdir: async (p, o) => void mkdirSync(p, o),
  writeFile: async (p, d, o) => writeFileSync(p, d, o),
  rename: async (a, b) => renameSync(a, b),
  link: async (a, b) => linkSync(a, b),
  rm: async (p, o) => rmSync(p, o),
  rmdir: async (p) => rmdirSync(p),
  unlink: async (p) => unlinkSync(p),
  lstat: async (p) => lstat(p, { bigint: true }),
  readdir: async (p) => readdir(p),
  rmSync,
  rmdirSync,
  unlinkSync,
  lstatSync: (p) => lstatSync(p, { bigint: true }),
  readdirSync: (p) => readdirSync(p),
  writeFileSync: (p, d, o) => writeFileSync(p, d, o),
  createSync: (p, mode) => openSync(p, 'wx+', mode),
  fillSync: (_p, handle, d) => writeFileSync(handle, d),
};

/** Start of the names under which a Mac keeps what a file system cannot (FAT, exFAT): "._x" belongs to "x". */
const COMPANION = '._';

/**
 * What this run made, by path relative to the target: file system identity
 * and, for files, size, change time (mtime) and status change time (ctime).
 */
type MoveJournal = Map<string, JournalEntry>;

/** One entry of the journal (see MoveJournal). */
interface JournalEntry {
  readonly dev: bigint;
  readonly ino: bigint;
  readonly dir: boolean;
  readonly size: bigint;
  readonly mtimeNs: bigint;
  readonly ctimeNs: bigint;
}

/**
 * What: The journal entry of an entry as it is now (see MoveJournal).
 * Why: The journal is written once from the finished working folder and
 *   renewed for an entry right after it is placed (placing sets its status
 *   change time).
 * Security/quality: Exact lstat values only (bigint, so two file numbers
 *   never look alike through rounding); links are recorded, not followed.
 */
function journalEntry(info: BigIntStats): JournalEntry {
  return { dev: info.dev, ino: info.ino, dir: info.isDirectory(), size: info.size, mtimeNs: info.mtimeNs, ctimeNs: info.ctimeNs };
}

/**
 * What: Tells whether an entry still looks as recorded, whatever its file
 *   number: same device and kind and, for a file, same size and change time.
 * Why: Some file systems give an entry a new number when it is moved
 *   (FAT on Windows), so the number alone cannot always be asked for.
 * Security/quality: Never enough by itself to call an entry the run's own;
 *   used together with the file number or right after a rename that worked.
 */
function looksAsRecorded(made: JournalEntry, info: BigIntStats): boolean {
  return made.dev === info.dev && made.dir === info.isDirectory() && (made.dir || (made.size === info.size && made.mtimeNs === info.mtimeNs));
}

/**
 * What: Records every folder and file of the finished working folder (its
 *   marker excepted) before anything moves into the target.
 * Why: Taking back may only remove what this run made. A move usually
 *   keeps device and inode, so each entry can later be recognised in the
 *   target; where it does not, renewPlaced records the new number.
 * Security/quality: Links are recorded as what they are (lstat) and never
 *   followed.
 */
async function journalOf(work: string): Promise<MoveJournal> {
  const journal: MoveJournal = new Map();
  const walk = async (dir: string, rel: string): Promise<void> => {
    for (const name of await readdir(dir)) {
      if (rel === '' && name === INCOMPLETE_MARK) continue;
      const path = join(dir, name);
      const key = rel === '' ? name : `${rel}/${name}`;
      const info = await lstat(path, { bigint: true });
      journal.set(key, journalEntry(info));
      if (info.isDirectory()) await walk(path, key);
    }
  };
  await walk(work, '');
  return journal;
}

/**
 * What: Tells whether an entry in the target is, unchanged, one this run
 *   made (see journalOf).
 * Why: The single rule of taking back: only what the run provably made.
 * Security/quality: Same device and inode and kind; a file must also keep
 *   its size, its change time and its status change time, so one written
 *   to since is left alone, even if its change time was set back (that
 *   sets the status change time anew). "moving" names the one entry whose
 *   placing was under way: placing itself sets its status change time, so
 *   for it only identity, size and change time count.
 */
function madeByRun(journal: MoveJournal, rel: string, info: BigIntStats, moving?: string): boolean {
  const made = journal.get(rel);
  if (made === undefined || made.ino !== info.ino || !looksAsRecorded(made, info)) return false;
  return made.dir || rel === moving || (moving !== undefined && rel === `${COMPANION}${moving}`) || made.ctimeNs === info.ctimeNs;
}

/**
 * What: Records an entry anew right after it was placed without an error:
 *   its new status change time and, if it was renamed and the file system
 *   gave it a new number, that number (for a folder also those of the
 *   run's entries in it).
 * Why: Placing sets the status change time, and FAT on Windows numbers a
 *   file by its place in the folder. Without this the run would not know
 *   its own entries again when it takes them back, and part of a decrypted
 *   case would stay without its marker.
 * Security/quality: Runs synchronously, straight after a step that reported
 *   success, so no stop signal can come between; after a step that went
 *   through but reported an error, a signal can. A new number is taken only
 *   after a rename counted as done (see placeEntry), once the old name is
 *   provably gone, and only for an entry that looks as recorded; entries
 *   that are not in the journal are never added. An entry that changed or
 *   cannot be read is not recorded anew: taking back then leaves it, names
 *   it and keeps the marker.
 */
function renewPlaced(fs: MoveFs, journal: MoveJournal, from: string, to: string, name: string, renamed: boolean): void {
  const info = lstatOrNone(fs, to);
  const made = journal.get(name);
  if (info === undefined || made === undefined) return;
  if (madeByRun(journal, name, info, name)) {
    journal.set(name, journalEntry(info));
    return;
  }
  if (!renamed || !goneSync(fs, from)) return;
  const renew = (rel: string, path: string): void => {
    const was = journal.get(rel);
    const now = lstatOrNone(fs, path);
    if (was === undefined || now === undefined || !looksAsRecorded(was, now)) return;
    if (was.ino !== now.ino) journal.set(rel, journalEntry(now));
    if (was.dir) for (const n of fs.readdirSync(path)) renew(`${rel}/${n}`, join(path, n));
  };
  renew(name, to);
}

/**
 * What: lstat, or nothing if the entry is not there or cannot be read
 *   (synchronous).
 * Why: Only an entry that is seen can be recorded anew.
 * Security/quality: "Nothing" does not mean that the name is free or the
 *   entry gone; that is what goneSync and isGone are for.
 */
function lstatOrNone(fs: MoveFs, path: string): BigIntStats | undefined {
  try {
    return fs.lstatSync(path);
  } catch {
    return undefined;
  }
}

/**
 * What: Tells whether an error of lstat says that there is no such entry.
 * Why: Any other error (a drive that does not answer, no permission) leaves
 *   open what is there.
 * Security/quality: In doubt an entry counts as still there, so nothing of
 *   a case is forgotten and no name is taken for free.
 */
function isGone(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === 'ENOENT';
}

/** Whether a name is provably free (synchronous; see isGone). */
function goneSync(fs: MoveFs, path: string): boolean {
  try {
    fs.lstatSync(path);
    return false;
  } catch (error) {
    return isGone(error);
  }
}

/**
 * What: The codes with which a file system says it has no hard links.
 * Why: FAT and exFAT give EPERM or ENOTSUP on macOS and Linux, and on
 *   Windows EISDIR; there a file is moved onto a free name instead.
 * Security/quality: Only asked for a file. It is moved instead only if its
 *   new name is provably free; if something is there, these codes count as
 *   "taken" only for an entry that cannot be the run's (see placeEntry).
 *   Any other code (no space, no permission) fails the move.
 */
const NO_HARD_LINKS = new Set(['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EISDIR']);

/**
 * What: The codes with which a rename says that something else is at the
 *   new name.
 * Why: Any other error (a drive that does not answer, no space) can come in
 *   the middle of a step, with part of the entry at the new name already.
 * Security/quality: Windows answers EPERM for a taken name, but also for
 *   much else, so EPERM is not among them: in doubt the marker stays.
 */
const NAME_TAKEN = new Set(['EEXIST', 'ENOTEMPTY', 'ENOTDIR', 'EISDIR']);

/**
 * What: Places one finished entry of the working folder in the target
 *   under the same name, without ever replacing anything there: a file
 *   gets its new name as a hard link (which fails if the name is taken)
 *   and loses the old one; a folder is moved only onto a name that is free.
 * Why: A plain rename replaces a file of the same name that someone put
 *   into the target meanwhile; that file would be lost, or, if the run then
 *   failed, taken back as if it were the run's.
 * Security/quality: A name that is taken is reported as "exists" and the
 *   entry there is left as it is; but only if it is provably not the run's
 *   own: it was there before the first step, or the step says so and the
 *   entry cannot be the run's (see mayBeOwn). In doubt the step's error is
 *   passed on, and taking back looks at the entry (and keeps the marker if
 *   it cannot tell). Where the file system has no hard links (FAT, exFAT) a
 *   file is moved like a folder: onto a name that was free just before.
 *   Only an entry made in that same instant could be replaced then (for a
 *   folder only an empty one, as a rename never replaces a folder with
 *   content). Returns whether the entry was renamed (it may then have a new
 *   file number, see renewPlaced).
 */
async function placeEntry(fs: MoveFs, from: string, to: string): Promise<boolean> {
  const source = await fs.lstat(from);
  const recorded = journalEntry(source);
  const inside = new Set(recorded.dir ? await fs.readdir(from) : []);
  // A step may go through and still report an error (a network drive whose
  // reply was lost): the entry at the new name is then this very one, by
  // device, file number, size and change time, and the step counts as
  // done; after a rename the old name must be gone, too.
  const landed = async (step: 'link' | 'rename'): Promise<boolean> => {
    const now = await fs.lstat(to).catch(() => undefined);
    if (now === undefined || now.ino !== recorded.ino || !looksAsRecorded(recorded, now)) return false;
    return step === 'link' || (await fs.lstat(from).then(() => false, isGone));
  };
  const same = (info: BigIntStats | undefined): boolean => info !== undefined && info.ino === recorded.ino && info.dev === recorded.dev;
  const taken = (code: string): CaseError => new CaseError('exists', `${to} (${code})`);
  // Whether the entry at the new name may come from the step that failed.
  // The file number does not tell: a drive may give a second name a number
  // of its own, or rename by copying and then deleting, and stop half way.
  const mayBeOwn = async (step: 'link' | 'rename', there: BigIntStats): Promise<boolean> => {
    if (there.isDirectory() !== recorded.dir) return false;
    // A link is the whole file or nothing; a copy may be cut short.
    if (!recorded.dir) return step === 'rename' || same(there) || (there.size === recorded.size && there.mtimeNs === recorded.mtimeNs);
    const names = await fs.readdir(to).catch(() => undefined);
    return names === undefined || names.length === 0 || names.some((n) => inside.has(n));
  };
  // Ends a failed step: "exists" only if the step says that the name is
  // taken, the run's entry is still at the old name and the one at the new
  // name cannot be the run's; otherwise the step's own error.
  const failed = async (step: 'link' | 'rename', error: unknown): Promise<never> => {
    const code = (error as NodeJS.ErrnoException).code ?? '';
    const here = await fs.lstat(from).catch(() => undefined);
    const there = await fs.lstat(to).catch(() => undefined);
    // A code that says "no hard links" should mean that nothing was made.
    // That is not relied on: mayBeOwn still looks at the entry.
    const says = step === 'link' ? code === 'EEXIST' || NO_HARD_LINKS.has(code) : NAME_TAKEN.has(code);
    if (!says || there === undefined || !same(here) || (await mayBeOwn(step, there))) throw error;
    throw taken(code);
  };
  // Free only if there is provably nothing; a name that cannot be read
  // fails the move.
  const free = async (): Promise<boolean> =>
    fs.lstat(to).then(() => false, (error: unknown) => {
      if (isGone(error)) return true;
      throw error;
    });
  const rename = async (): Promise<true> => {
    await fs.rename(from, to).catch(async (error: unknown) => {
      if (!(await landed('rename'))) await failed('rename', error);
    });
    return true;
  };
  // Nothing was done yet, so what is there now is someone else's.
  if (!(await free())) throw taken('EEXIST');
  if (recorded.dir) return rename();
  let linked = true;
  await fs.link(from, to).catch(async (error: unknown) => {
    if (await landed('link')) return;
    // No hard links on this file system (FAT, exFAT): moved onto a free
    // name instead. Any other error (no space, no permission) is the move's.
    if (!NO_HARD_LINKS.has((error as NodeJS.ErrnoException).code ?? '') || !(await free())) await failed('link', error);
    linked = false;
  });
  if (!linked) return rename();
  await fs.unlink(from);
  return false;
}

/**
 * What: Removes an entry this run placed in the target, and within a
 *   folder only what the run made; everything else stays and is listed.
 * Why: Files someone else put there during the run (or changed since)
 *   must never be deleted; in doubt they stay and are named.
 * Security/quality: Folders are removed only when empty (rmdir), never as
 *   a whole; a step that fails throws, so the caller keeps the marker. An
 *   entry that cannot be read may still be there, so it is listed, too.
 */
async function removeMade(fs: MoveFs, journal: MoveJournal, target: string, rel: string, foreign: string[], moving?: string): Promise<void> {
  const path = join(target, ...rel.split('/'));
  let info: BigIntStats | undefined;
  try {
    info = await fs.lstat(path);
  } catch (error) {
    if (isGone(error)) return;
  }
  if (info === undefined || !madeByRun(journal, rel, info, moving)) {
    foreign.push(rel);
    return;
  }
  if (!info.isDirectory()) return fs.unlink(path);
  for (const name of await fs.readdir(path)) await removeMade(fs, journal, target, `${rel}/${name}`, foreign, moving);
  if (foreign.some((f) => f.startsWith(`${rel}/`))) return;
  // Looked at again: on Windows rmdir would also remove a link that has
  // taken the folder's place since. Synchronous, so nothing of this
  // process comes between the look and the removal.
  if (!madeByRun(journal, rel, fs.lstatSync(path), moving)) return void foreign.push(rel);
  await fs.rmdir(path);
}

/**
 * What: removeMade, synchronously, while the process ends on a stop
 *   signal: removes what this run placed and made, unchanged; lists the
 *   rest in "foreign".
 * Why: A signal handler cannot wait for promises; the same rule holds on a
 *   stop as on a failure: only what the run provably made goes.
 * Security/quality: "moving" is the entry whose placing was under way when
 *   the signal came: it is in the target only if its move went through, and
 *   then it is recognised by its identity (see madeByRun). Folders are
 *   removed only when empty; a step that fails throws, so the caller keeps
 *   the marker.
 */
function removeMadeSync(fs: MoveFs, journal: MoveJournal, target: string, rel: string, foreign: string[], moving?: string): void {
  const path = join(target, ...rel.split('/'));
  let info: BigIntStats | undefined;
  try {
    info = fs.lstatSync(path);
  } catch (error) {
    if (isGone(error)) return;
  }
  if (info === undefined || !madeByRun(journal, rel, info, moving)) {
    foreign.push(rel);
    return;
  }
  if (!info.isDirectory()) return fs.unlinkSync(path);
  for (const name of fs.readdirSync(path)) removeMadeSync(fs, journal, target, `${rel}/${name}`, foreign, moving);
  if (foreign.some((f) => f.startsWith(`${rel}/`))) return;
  // Looked at again, as in removeMade.
  if (!madeByRun(journal, rel, fs.lstatSync(path), moving)) return void foreign.push(rel);
  fs.rmdirSync(path);
}

/**
 * What: What is known about a target's marker: it is there, it is missing,
 *   or it could not be checked.
 * Why: A folder that cannot be read says nothing about its marker, and the
 *   user must not be told that it is missing, nor that it stays.
 * Security/quality: "there" and "missing" are only said when shown; every
 *   caller must deal with the third case, as the type names it.
 */
export type MarkerState = 'there' | 'missing' | 'unknown';

/**
 * What: Makes sure the target carries its ".incomplete" marker: makes it
 *   anew if it is missing; returns what is known about it afterwards.
 * Why: Someone else may have removed the marker during the run. While
 *   anything of a case may be in the target, it must not look like a whole
 *   case, and no message may say that the marker stays if it does not, or
 *   that it is missing if it is only out of reach.
 * Security/quality: Made with "wx", so nothing is replaced and no link is
 *   followed; a link in its place counts as missing, as it may lead
 *   nowhere. If it cannot be looked at, EEXIST still shows that something
 *   has its name; any other error leaves it open ("unknown").
 *   Synchronous, so it also works while a stop signal ends the process.
 */
export function keepMarker(target: string, fs: MoveFs = NODE_MOVE_FS): MarkerState {
  const mark = join(target, INCOMPLETE_MARK);
  try {
    fs.writeFileSync(mark, '', { flag: 'wx', mode: 0o644 });
    return 'there';
  } catch (refused) {
    try {
      return fs.lstatSync(mark).isSymbolicLink() ? 'missing' : 'there';
    } catch (unseen) {
      if (isGone(unseen)) return 'missing';
      return (refused as NodeJS.ErrnoException).code === 'EEXIST' ? 'there' : 'unknown';
    }
  }
}

/**
 * What: The reason to report when something may be left in the target: the
 *   given one while the marker is there, otherwise what is wrong with it.
 * Why: The given reasons say that the marker stays.
 * Security/quality: Nothing is said about the marker that was not shown.
 */
function reasonWith(marker: MarkerState, reason: 'foreign-left' | 'incomplete'): CaseError['reason'] {
  return marker === 'there' ? reason : marker === 'missing' ? 'unmarked' : 'marker-unknown';
}

/**
 * What: Removes the marker of a target.
 * Why: The removal may go through and still report an error (a network
 *   drive whose reply was lost). Taken for a failure, that would undo a
 *   move that is whole, without a marker to cover the undoing.
 * Security/quality: An error is passed over only if the marker is provably
 *   gone; otherwise it is thrown, and the target stays refused.
 */
async function dropMarker(target: string, fs: MoveFs): Promise<void> {
  const mark = join(target, INCOMPLETE_MARK);
  await fs.rm(mark, { force: true }).catch((error: unknown) => {
    if (!goneSync(fs, mark)) throw error;
  });
}

/** dropMarker, synchronously, while the process ends on a stop signal; the same rule holds. */
function dropMarkerSync(target: string, fs: MoveFs): void {
  const mark = join(target, INCOMPLETE_MARK);
  try {
    fs.rmSync(mark, { force: true });
  } catch (error) {
    if (!goneSync(fs, mark)) throw error;
  }
}

/** A target claimed for one run: its path and the first folder the claim made, if any; forgotten once they were taken back. */
export interface CaseTargetClaim {
  readonly target: string;
  made?: string;
}

/**
 * What: Turns a file system error of a move or an opening into the case
 *   error "move-failed", naming the file and the system's code.
 * Why: "No space left" or "permission denied" in the target must not be
 *   shown as a problem reading the source.
 * Security/quality: Errors that are already the tool's own (CaseError and
 *   the like, without a system code) pass unchanged.
 */
function moveFailed(error: unknown, where: string): unknown {
  const e = error as NodeJS.ErrnoException & { dest?: string };
  if (error instanceof CaseError || typeof e?.code !== 'string') return error;
  // A failed link or rename names the new place in the target (dest), the
  // one the user can act on, rather than the working folder.
  return new CaseError('move-failed', `${e.dest ?? e.path ?? where} (${e.code})`);
}

/**
 * What: Claims the target of a move or an opening for this run: checks it
 *   (checkCaseTarget), makes it and any missing parent folders, and creates
 *   its ".incomplete" marker only if no other run did; then clears working
 *   folders earlier runs left.
 * Why: Two runs into the same target must never mix; the marker, made with
 *   "wx", is the lock, and it also marks the case as incomplete until the
 *   run is done. "case open" claims before it records the opening, so a
 *   target that cannot take the copy leaves no record of an opening.
 * Security/quality: Only "already there" counts as another run's claim;
 *   any other failure (no permission, disk full) is reported as such, and
 *   folders made here are taken back. Returns the first folder made, so a
 *   failed run removes what it made and nothing else. "checkTarget" is the
 *   caller's rule for what may already be in the target; the default is the
 *   strict one of a move or an opening.
 */
export async function claimCaseTarget(target: string, fs: MoveFs = NODE_MOVE_FS, onClaim?: (claim: CaseTargetClaim) => void, checkTarget: (target: string) => Promise<void> = checkCaseTarget): Promise<CaseTargetClaim> {
  await checkTarget(target);
  const made = await makeMissingFolders(target, fs);
  const claim: CaseTargetClaim = { target, ...(made === undefined ? {} : { made }) };
  try {
    await fs.writeFile(join(target, INCOMPLETE_MARK), '', { flag: 'wx', mode: 0o644 });
    // Handed over at once (before any further wait), so a stop signal from
    // here on takes the claim back.
    onClaim?.(claim);
  } catch (error) {
    // Another run made the marker first: that run owns the target.
    if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw new CaseError('incomplete', target);
    removeMadeFolders(claim, fs);
    throw moveFailed(error, target);
  }
  let clearing = target;
  try {
    for (const n of await readdir(target)) {
      clearing = join(target, n);
      if (WORK_FOLDER.test(n) && (await isLeftWorkFolder(clearing))) await clearWorkFolder(clearing, fs);
    }
  } catch (error) {
    // The claim goes back, so the next try is not refused as unfinished once
    // the cause is gone. If even that fails, the marker stays and is named.
    await releaseCaseTarget(claim, fs).catch((failed: unknown) => {
      throw new CaseError(reasonWith(keepMarker(target, fs), 'incomplete'), `${target} (${(error as Error).message}; taking back failed: ${(failed as Error).message})`);
    });
    throw moveFailed(error, clearing);
  }
  return claim;
}

/**
 * What: Makes a path's missing folders one by one, from the top down, and
 *   returns the topmost one from which on every folder down to the path was
 *   made here (nothing if the path itself was there already).
 * Why: Taking back removes exactly the folders a claim made. One call that
 *   makes them all reports the first one in the system's own spelling (on
 *   Windows not the target's), which cannot be compared safely; a folder
 *   made by a call of its own is known to be the run's, whatever its name
 *   looks like.
 * Security/quality: A folder that is there already when its turn comes
 *   belongs to someone else, even if it was missing a moment before: it and
 *   everything above it is never taken back. If one cannot be made, those
 *   made before it are removed again, each only while empty.
 */
async function makeMissingFolders(target: string, fs: MoveFs, mode?: number): Promise<string | undefined> {
  const missing: string[] = [];
  for (let dir = target; (await lstat(dir).catch(() => undefined)) === undefined; dir = dirname(dir)) {
    missing.unshift(dir);
    if (dirname(dir) === dir) break;
  }
  let made: string | undefined;
  let last = target;
  for (const dir of missing) {
    try {
      await fs.mkdir(dir, mode === undefined ? {} : { mode });
      made ??= dir;
      last = dir;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'EEXIST') {
        made = undefined;
        continue;
      }
      if (made !== undefined) removeMadeFolders({ target: last, made }, fs);
      throw moveFailed(error, target);
    }
  }
  return made;
}

/**
 * What: Gives a claimed target back unused: removes the marker and the
 *   folders the claim made.
 * Why: "case open" claims before it decrypts; if the opening is then
 *   refused (wrong key, the case changed), the target is as before.
 * Security/quality: Throws if the marker cannot be removed, so the caller
 *   reports it; the target is then still refused by every command.
 */
export async function releaseCaseTarget(claim: CaseTargetClaim, fs: MoveFs = NODE_MOVE_FS): Promise<void> {
  await dropMarker(claim.target, fs);
  removeMadeFolders(claim, fs);
}

/**
 * What: Removes the folders a claim made, from the target up to the first
 *   folder made, each only while empty, and then forgets them.
 * Why: A failed run into "a/b/case" that made all three leaves none of
 *   them behind.
 * Security/quality: rmdir only removes empty folders, so a file the user
 *   or the system put there meanwhile keeps its folder. On Windows rmdir
 *   also removes a link to a folder, so each is looked at first: a link
 *   another program put in a folder's place stays. It stops at the first
 *   folder it cannot remove. All in one go, so a stop signal never
 *   comes between two of them; forgotten, as a folder of the same name that
 *   is there later is someone else's.
 */
function removeMadeFolders(claim: CaseTargetClaim, fs: MoveFs): void {
  const folders = madeFolders(claim);
  delete claim.made;
  try {
    for (const dir of folders) {
      if (!fs.lstatSync(dir).isDirectory()) return;
      fs.rmdirSync(dir);
    }
  } catch {
    // Not empty, or not to be removed: it stays, and so do those above it.
  }
}

/**
 * What: The folders a claim made, innermost first, from the target up to
 *   the first folder made.
 * Why: Only these may go when the target is given back.
 * Security/quality: Never goes above the first folder the claim made, so
 *   a folder that was there before is never touched.
 */
function madeFolders(claim: CaseTargetClaim): string[] {
  // Only a folder on the target's own path (the target or one above it).
  if (claim.made === undefined || !(claim.target === claim.made || claim.target.startsWith(`${claim.made}${sep}`))) return [];
  const out: string[] = [];
  for (let dir = claim.target; ; dir = dirname(dir)) {
    out.push(dir);
    if (dir === claim.made || dirname(dir) === dir) break;
  }
  return out;
}

/**
 * What: Gives a claimed target back on a stop signal (see
 *   releaseCaseTarget), synchronously.
 * Why: "case open" holds a claim while it decrypts; Ctrl+C then must not
 *   leave the marker behind.
 * Security/quality: Throws if the marker cannot be removed, so the signal
 *   step can say so; the target is then still refused by every command.
 */
export function releaseCaseTargetSync(claim: CaseTargetClaim, fs: MoveFs = NODE_MOVE_FS): void {
  dropMarkerSync(claim.target, fs);
  removeMadeFolders(claim, fs);
}

/** Files that go beside the case into a folder of the user's choice (key shares). */
export interface BesideFiles {
  readonly folder: string;
  readonly files: ReadonlyArray<{ readonly name: string; readonly text: string }>;
  /** Throws if the folder is in the wrong place; asked right before anything is written there. */
  readonly refuse?: () => void;
}

/** What a run has made beside the case so far, as needed to take it back. */
interface BesideState {
  readonly folder: string;
  /** The first folder made for it, if any. */
  made?: string;
  /** The folder the files went into, by device and file number. */
  id?: { readonly dev: bigint; readonly ino: bigint };
  /** Access rights of a folder that was there before (with the sticky and group bits), if they were changed. */
  modeBefore?: number;
  /** Files that may be there; one provably removed is taken out. "started": the name was free, but it is not known whether the file was made. */
  readonly files: Map<string, { readonly entry: JournalEntry; readonly whole: boolean } | 'started'>;
}

/**
 * What stays behind when taking back did not fully work. The error carries
 * it in parts, as the words differ between moving, opening and encrypting;
 * it names paths only, never what is in the files.
 */
export interface LeftOver {
  readonly target: string;
  /** Entries in the target that are not provably the run's. */
  readonly left: readonly string[];
  /** Files beside the case (full paths) that may hold a key share. */
  readonly beside: readonly string[];
  /** Whether a step of taking back failed, so more may be left. */
  readonly stepFailed: boolean;
  readonly marker: MarkerState;
}

/** Points while a case is placed at which a test can hold or fail a run. */
export type PlacePoint = 'place-claimed' | 'place-built' | 'place-locked' | 'place-compared' | 'place-shares' | 'place-ready' | 'place-done' | 'place-noted';

/** How a case is placed (see placeCase). */
export interface PlaceOptions {
  /** A claim the caller made already; the run owns it and gives it back on failure. */
  readonly claimed?: CaseTargetClaim;
  /** What may already be in the target (see claimCaseTarget). */
  readonly checkTarget?: (target: string) => Promise<void>;
  /**
   * Place exactly what "build" made, for encrypted cases: anything that
   * appears in the working folder afterwards stops the run, and the "._"
   * files a Mac makes on FAT and exFAT go along with the file they belong to.
   */
  readonly exact?: boolean;
  /** Told on a stop signal what stays behind; must write synchronously. */
  readonly onStopLeft?: (leftOver: LeftOver) => void;
  /** Told what stays behind after a failure, before the error is thrown, so a stop signal while the caller tidies up does not hide it. */
  readonly onLeft?: (leftOver: LeftOver) => void;
  /** Replaces the file system steps, in tests only. */
  readonly fs?: MoveFs;
  /** Holds or fails the run at a known point, in tests only. */
  readonly pause?: (point: PlacePoint) => Promise<void>;
}

/**
 * What: Writes files beside the case into the folder the user chose. The
 *   folder is made if it is missing and is private to this user in any case.
 * Why: Key shares are the one thing that opens a case and is written in
 *   plain form, so they are written last and must go again if the case is
 *   not placed after all.
 * Security/quality: Never replaces a file ("wx"). Each file is made empty
 *   and recorded, then filled through the same handle and recorded again,
 *   also when filling fails: FAT and exFAT give a file its number only with
 *   its first content, and a run that fails half way (disk full) must still
 *   know its own file. The folder is recorded too, so its access rights are
 *   only ever given back to that very folder. All steps on the files are
 *   synchronous, so no stop signal can come between making a file and
 *   recording it.
 */
async function writeBeside(fs: MoveFs, beside: BesideFiles, state: BesideState): Promise<void> {
  // Asked before the folder is made and again when it is there: a link may
  // have been put in its place since the choices were checked.
  beside.refuse?.();
  const made = await makeMissingFolders(state.folder, fs, 0o700);
  if (made !== undefined) state.made = made;
  beside.refuse?.();
  const folder = statSync(state.folder, { bigint: true });
  if (!folder.isDirectory()) throw Object.assign(new Error(`ENOTDIR: not a folder, ${state.folder}`), { code: 'ENOTDIR', path: state.folder });
  state.id = { dev: folder.dev, ino: folder.ino };
  const mode = Number(folder.mode) & 0o7777;
  if (mode !== 0o700) {
    if (made === undefined) state.modeBefore = mode;
    chmodSync(state.folder, 0o700);
  }
  for (const f of beside.files) {
    const path = join(state.folder, f.name);
    if (!goneSync(fs, path)) throw Object.assign(new Error(`EEXIST: file already exists, ${path}`), { code: 'EEXIST', path });
    state.files.set(path, 'started');
    let handle: number;
    try {
      handle = fs.createSync(path, 0o600);
    } catch (error) {
      // Someone else was faster: the file there is theirs.
      if ((error as NodeJS.ErrnoException).code === 'EEXIST') state.files.delete(path);
      throw error;
    }
    const record = (): void => void state.files.set(path, { entry: journalEntry(fstatSync(handle, { bigint: true })), whole: false });
    try {
      record();
      try {
        fs.fillSync(path, handle, f.text);
      } finally {
        record();
      }
    } finally {
      closeSync(handle);
    }
    const entry = journalEntry(fs.lstatSync(path));
    const own = state.files.get(path);
    if (own === undefined || own === 'started' || own.entry.dev !== entry.dev || own.entry.ino !== entry.ino || entry.size !== BigInt(Buffer.byteLength(f.text))) throw Object.assign(new Error(`EIO: file is not whole, ${path}`), { code: 'EIO', path });
    state.files.set(path, { entry, whole: true });
  }
}

/**
 * What: Gives a folder its earlier access rights back, if it still is the
 *   folder they were taken from.
 * Why: The path may lead to another folder by now, and a private one of the
 *   user's must not become readable for others.
 * Security/quality: Looks at and changes the folder through one handle, so
 *   nothing can be swapped in between. If it fails, the folder stays
 *   private: stricter than before, and nothing is lost.
 */
function giveRightsBack(folder: string, id: BesideState['id'], mode: number): void {
  let handle: number | undefined;
  try {
    handle = openSync(folder, 'r');
    const now = fstatSync(handle, { bigint: true });
    if (now.dev === id?.dev && now.ino === id.ino) fchmodSync(handle, mode);
  } catch {
    // Stays private (see above).
  } finally {
    if (handle !== undefined) closeSync(handle);
  }
}

/**
 * What: Removes the files this run wrote beside the case and the folders it
 *   made for them; returns the files it left, with their full paths.
 * Why: Shares of a case that was never placed open nothing, but nobody can
 *   tell by looking at them, and they would block a second try.
 * Security/quality: Synchronous, so it is the same on an error and on a
 *   stop signal. A file goes only if it is the very one the run made and,
 *   once it was whole, unchanged since; one that cannot be read, changed,
 *   replaced or removed stays and is returned. One file that stays does not
 *   keep the others from going. If the folder is no longer the one the
 *   files went into (moved away, or a link now leads elsewhere), a missing
 *   file proves nothing: it is returned as left. The folder gets its access
 *   rights back only when no share is left in it, and only that very folder.
 *   A stop signal while an error is dealt with calls it a second time: what
 *   it has provably removed is then neither looked for nor returned, and
 *   rights and folders it has dealt with are not touched again.
 */
function removeBeside(fs: MoveFs, state: BesideState): string[] {
  const left: string[] = [];
  const gone: string[] = [];
  const sameFolder = (): boolean => {
    try {
      const now = statSync(state.folder, { bigint: true });
      return now.dev === state.id?.dev && now.ino === state.id.ino;
    } catch {
      return false;
    }
  };
  // Stopped before the folder was known: nothing was written yet.
  const removeFolders = (): void => {
    if (state.made !== undefined) removeMadeFolders({ target: state.folder, made: state.made }, fs);
    delete state.made;
  };
  if (state.id === undefined) {
    removeFolders();
    return left;
  }
  const moved = !sameFolder();
  for (const [path, was] of state.files) {
    try {
      const now = fs.lstatSync(path);
      const own = was !== 'started' && was.entry.dev === now.dev && was.entry.ino === now.ino && !now.isDirectory() && (!was.whole || (looksAsRecorded(was.entry, now) && was.entry.ctimeNs === now.ctimeNs));
      if (own) fs.unlinkSync(path);
      (own && goneSync(fs, path) ? gone : left).push(path);
    } catch (error) {
      // Gone already (or the removal went through and only its answer was
      // lost): nothing is left. Anything else leaves the file in doubt.
      (moved || (!isGone(error) && !goneSync(fs, path)) ? left : gone).push(path);
    }
  }
  if (!moved && !sameFolder()) return [...state.files.keys()];
  for (const path of gone) state.files.delete(path);
  if (left.length > 0 || moved) return left;
  if (state.modeBefore !== undefined) giveRightsBack(state.folder, state.id, state.modeBefore);
  // Once only: what is changed or made there later is someone else's.
  delete state.modeBefore;
  removeFolders();
  return left;
}

/**
 * What: Places a case in its target. In this order: "check" (may refuse),
 *   the claim of the target, "build" (writes the finished case into the
 *   working folder it is given), then "commit", which gets the function
 *   that puts the case in place and calls it exactly once. That function
 *   writes the files beside the case, moves the entries up, removes the
 *   working folder and, last, the marker.
 * Why: "commit" lets the caller do its own steps right before and after the
 *   case appears, for example compare the original and note the new case in
 *   it, both under a lock it already holds.
 * Security/quality:
 *   - The working folder lies inside the target, so placing is only
 *     renaming, also at the root of a volume. It is made for this user only
 *     and carries its own marker.
 *   - Until the marker is gone, any error (also one of "commit") and any
 *     stop signal take back the files beside the case, the working folder,
 *     what was placed, the marker and the folders made: only what the
 *     journal shows to be the run's and unchanged. Anything else stays and
 *     is named, and then the marker stays, too. If a step of taking back
 *     fails, the marker also stays; if it is missing it is made anew, and if
 *     that fails, or it cannot be checked, the error says so.
 *   - Once the marker is gone nothing is taken back any more; an error
 *     after that is passed on as it is.
 *   - A process killed outright leaves the marker, so the case commands
 *     refuse the case.
 */
export async function placeCase<B, R>(target: string, options: PlaceOptions, check: () => Promise<void>, build: (work: string) => Promise<B>, commit: (built: B, place: (beside?: BesideFiles) => Promise<void>) => Promise<R>): Promise<R> {
  const fs = options.fs ?? NODE_MOVE_FS;
  const finalTarget = resolve(target);
  let claim = options.claimed;
  let work: string | undefined;
  // Entries this run moved into the target, and the journal of what it
  // made: taking back removes only these, unchanged, so nothing someone
  // else put there or changed meanwhile is ever removed.
  const placed: string[] = [];
  // The entry being placed right now: on a stop signal its move may have
  // gone through or not; it is checked like every placed entry.
  let moving: string | undefined;
  let journal: MoveJournal = new Map();
  let besideState: BesideState | undefined;
  let done = false;
  // Registered before the first wait, so a claim handed over is never
  // without a way back on a stop signal.
  const forget = onSignal(() => takeBackSync());
  try {
    try {
      await check();
    } catch (error) {
      // A claim handed over is given back when the source is refused.
      if (claim !== undefined) await releaseCaseTarget(claim, fs).catch(() => undefined);
      throw error;
    }
    // The claim is known here the moment its marker exists, so a stop
    // signal while it clears old working folders takes it back too.
    claim ??= await claimCaseTarget(finalTarget, fs, (c) => {
      claim = c;
    }, options.checkTarget).catch((error: unknown) => {
      // It gave its claim back itself, so nothing here is this run's now.
      claim = undefined;
      throw error;
    });
    const owned: CaseTargetClaim = claim;
    try {
      await options.pause?.('place-claimed');
      work = join(finalTarget, `${MOVE_PREFIX}${randomUUID()}`);
      await fs.mkdir(work, { mode: 0o700 });
      await fs.writeFile(join(work, INCOMPLETE_MARK), '', { flag: 'wx', mode: 0o644 });
      const built = await build(work);
      journal = await journalOf(work);
      await options.pause?.('place-built');
      const result = await commit(built, (beside) => putInPlace(work as string, beside));
      if (!done) throw new Error('the case was not put in place');
      return result;
    } catch (error) {
      if (done) throw error;
      const { left, beside } = await takeBack(owned, error).catch((failure: unknown) => {
        if (failure instanceof CaseError && failure.leftOver !== undefined) options.onLeft?.(failure.leftOver);
        throw failure;
      });
      // What is not provably the run's stays, is named, and keeps the marker.
      if (left.length + beside.length > 0) {
        const marker = keepMarker(finalTarget, fs);
        const leftOver: LeftOver = { target: finalTarget, left, beside, stepFailed: false, marker };
        options.onLeft?.(leftOver);
        throw new CaseError(reasonWith(marker, 'foreign-left'), `${finalTarget}: ${[...left, ...beside].join(', ')}`, leftOver);
      }
      throw moveFailed(error, finalTarget);
    }
  } finally {
    forget();
  }

  /**
   * What: Puts the built case in place: files beside it, entries, then the
   *   working folder and the marker go.
   * Why: One function, so no caller can get the order wrong.
   * Security/quality: The entries move up one by one (same file system,
   *   never onto an entry that is there: see placeEntry). Each counts as
   *   placed before its move starts, so a stop signal while it runs checks
   *   it too; a name provably taken by someone else is dropped again.
   */
  async function putInPlace(from: string, beside: BesideFiles | undefined): Promise<void> {
    if (beside !== undefined) {
      besideState = { folder: resolve(beside.folder), files: new Map() };
      await writeBeside(fs, beside, besideState);
    }
    await options.pause?.('place-shares');
    if (options.exact === true) await refuseWorkChanged(from, false);
    const names = options.exact === true ? [...journal.keys()].filter((n) => !n.includes('/') && !isCompanion(n)) : (await readdir(from)).filter((n) => n !== INCOMPLETE_MARK);
    for (const name of names) {
      const companion = options.exact === true && journal.has(`${COMPANION}${name}`) ? `${COMPANION}${name}` : undefined;
      // The system moves a companion along and would replace one that is
      // there, so its name must be free, too.
      if (companion !== undefined && !goneSync(fs, join(finalTarget, companion))) throw new CaseError('exists', `${join(finalTarget, companion)} (EEXIST)`);
      moving = name;
      placed.push(name);
      if (companion !== undefined) placed.push(companion);
      let renamed: boolean;
      try {
        renamed = await placeEntry(fs, join(from, name), join(finalTarget, name));
      } catch (error) {
        if (error instanceof CaseError && error.reason === 'exists') placed.splice(placed.indexOf(name));
        throw error;
      }
      // Placing sets a file's status change time and may give an entry a
      // new number: recorded anew at once, so from here on any later
      // change shows and the run still knows its own entries.
      renewPlaced(fs, journal, join(from, name), join(finalTarget, name), name, renamed);
      if (companion !== undefined) {
        // Moved along by the system as a rule; if not, it is moved here.
        const own = goneSync(fs, join(from, companion)) || (await placeEntry(fs, join(from, companion), join(finalTarget, companion)));
        renewPlaced(fs, journal, join(from, companion), join(finalTarget, companion), companion, own);
      }
      moving = undefined;
    }
    if (options.exact === true) await refuseWorkChanged(from, true);
    await fs.rm(from, { recursive: true, force: true });
    await options.pause?.('place-ready');
    await dropMarker(finalTarget, fs);
    done = true;
  }

  /** Whether a name in the working folder is the "._" file of an entry the run made or of the marker. */
  function isCompanion(name: string): boolean {
    const of = name.startsWith(COMPANION) ? name.slice(COMPANION.length) : undefined;
    return of !== undefined && (of === INCOMPLETE_MARK || journal.has(of));
  }

  /**
   * What: Stops the run if the working folder does not hold exactly what
   *   "build" made ("placed": or, afterwards, if anything is left in it).
   * Why: What is in the working folder becomes part of the case. An entry
   *   someone else put there meanwhile must not get into it unseen, nor be
   *   deleted unseen with a run that reports success.
   * Security/quality: Compares names, file numbers, sizes and change times
   *   of the whole tree; links are not followed. The "._" file of the
   *   marker is no part of the case and is never placed.
   */
  async function refuseWorkChanged(from: string, placedAll: boolean): Promise<void> {
    const now = await journalOf(from);
    const mark = `${COMPANION}${INCOMPLETE_MARK}`;
    const expected = placedAll ? new Map<string, JournalEntry>() : journal;
    const odd = [...new Set([...expected.keys(), ...now.keys()])].filter((rel) => {
      if (rel === mark) return false;
      const was = expected.get(rel);
      const is = now.get(rel);
      return was === undefined || is === undefined || was.dev !== is.dev || was.ino !== is.ino || was.dir !== is.dir || (!was.dir && (was.size !== is.size || was.mtimeNs !== is.mtimeNs));
    });
    if (odd.length > 0) throw new CaseError('work-changed', odd.map((rel) => join(from, rel)).join(', '));
  }

  /**
   * What: Takes back the work of a run that failed: the files beside the
   *   case, the working folder, what it placed and made (unchanged, see
   *   removeMade), its marker and the folders it made; returns what it left
   *   because it is not provably the run's (or changed since). The marker
   *   then stays.
   * Why: A failed run must leave the target as it was, but never remove
   *   what someone else put there.
   * Security/quality: The files beside the case go first and whatever else
   *   happens, as they are the only plain ones. The working folder (random
   *   name, made with access for this user only) is the run's own as a
   *   whole; in the target only journalled entries go. The marker goes only
   *   after everything before it went: if a step fails or an entry is left,
   *   the marker stays (the case commands refuse the case) and the error names
   *   the folder. If the marker went missing, it is made anew, before the
   *   first step and again before the error; if that fails, or it cannot be
   *   checked, the error says so ("unmarked", "marker-unknown").
   */
  async function takeBack(owned: CaseTargetClaim, cause: unknown): Promise<{ left: string[]; beside: string[] }> {
    const left: string[] = [];
    keepMarker(finalTarget, fs);
    const beside = besideState === undefined ? [] : removeBeside(fs, besideState);
    try {
      if (work !== undefined) await fs.rm(work, { recursive: true, force: true });
      for (const name of placed) await removeMade(fs, journal, finalTarget, name, left, moving);
      if (left.length + beside.length > 0) return { left, beside };
      await dropMarker(finalTarget, fs);
    } catch (error) {
      const marker = keepMarker(finalTarget, fs);
      throw new CaseError(reasonWith(marker, 'incomplete'), `${finalTarget} (${(cause as Error).message}; taking back failed: ${(error as Error).message})`, { target: finalTarget, left, beside, stepFailed: true, marker });
    }
    removeMadeFolders(owned, fs);
    return { left, beside };
  }

  /**
   * What: Takes back the run's work when the process is stopped by a
   *   signal, by the same rules and in the same order as takeBack.
   * Why: Ctrl+C or a terminate signal must not leave part of a case
   *   without its marker, or a key share; it runs synchronously, as the
   *   process ends right after.
   * Security/quality: A step that throws ends it there, so the marker
   *   stays whenever anything before it could not be removed, and
   *   options.onStopLeft is told so. Entries that are not provably the
   *   run's stay, keep the marker, too, and are passed to
   *   options.onStopLeft, so the user is told. Before the claim nothing of
   *   this run is in the target.
   */
  function takeBackSync(): void {
    if (done || claim === undefined) return;
    const left: string[] = [];
    keepMarker(finalTarget, fs);
    const beside = besideState === undefined ? [] : removeBeside(fs, besideState);
    try {
      if (work !== undefined) fs.rmSync(work, { recursive: true, force: true });
      for (const name of placed) removeMadeSync(fs, journal, finalTarget, name, left, moving);
      if (left.length + beside.length === 0) releaseCaseTargetSync(claim, fs);
    } catch (error) {
      // The user is told so, what else stays, and how the marker stands.
      options.onStopLeft?.({ target: finalTarget, left, beside, stepFailed: true, marker: keepMarker(finalTarget, fs) });
      throw error;
    }
    if (left.length + beside.length > 0) options.onStopLeft?.({ target: finalTarget, left, beside, stepFailed: false, marker: keepMarker(finalTarget, fs) });
  }
}
