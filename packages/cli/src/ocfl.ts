/**
 * OCFL 1.1 storage root on disk: make it, add versions to objects, read
 * files of the head version, and check everything.
 *
 * What: File access for the rules in the core module (ocfl.ts there).
 * Why: A case keeps all its evidence in an OCFL storage root; nothing in
 *   it is ever changed or removed, every step adds a version.
 * Security/quality:
 *   - A new version is built completely outside the object (in a staging
 *     folder of the case, on the same disk), flushed, and moved into the
 *     object with one rename; only then are the object's root inventory
 *     and its sidecar replaced (new file and rename). A run stopped in
 *     between leaves a complete version whose inventory is newer than the
 *     root's; the next run finishes it from that version's own inventory.
 *   - Every file read through this module is checked against its digest
 *     in the inventory; inventories are checked for form and against
 *     their sidecar before use.
 *   - Paths come only from checked logical paths and the layout function.
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import { randomUUID } from 'node:crypto';
import { lstatSync, renameSync } from 'node:fs';
import { lstat, mkdir, open, readdir, rename, rm, stat, writeFile } from 'node:fs/promises';
import { basename, dirname, join, relative, sep } from 'node:path';
import {
  headFiles,
  inventoryProblems,
  inventoryText,
  nextInventory,
  OCFL_LAYOUT_CONFIG,
  OCFL_LAYOUT_EXTENSION,
  OCFL_LAYOUT_FILE,
  OCFL_OBJECT_DECLARATION,
  OCFL_ROOT_DECLARATION,
  ocflDigest,
  ocflObjectPath,
  sidecarText,
  versionChanges,
  versionName,
  versionNumber,
  type OcflInventory,
  type VersionFiles,
} from '@print-to-pdf/core';
import { freeLock, type LockFs, NODE_LOCK_FS, takeLock } from './filelock.ts';
import { NOT_PLAIN, NotPlainFileError, readPlainFile, readPlainText } from './plainfile.ts';

/** Folder of the storage root inside a case. */
export const OCFL_FOLDER = 'ocfl';
/** Folder for building versions, next to the storage root. */
export const STAGING_FOLDER = '.ptp-staging';

/** A problem with the storage root or one of its objects. */
export class OcflError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OcflError';
  }
}

/**
 * What: The newest version of an object is newer than its root inventory, but
 *   parts of it are missing or changed. The message names the part.
 * Why: Such a step cannot be finished; the user needs a backup, and must not
 *   hear only that a version exists.
 * Security/quality: Thrown before anything is written.
 */
export class DamagedStepError extends OcflError {
  constructor(detail: string) {
    super(detail);
    this.name = 'DamagedStepError';
  }
}

/**
 * What: Something in the storage is there, or may be, but could not be read.
 * Why: Missing read rights or a drive that fails are no damage. Whoever hears
 *   "missing" or "changed" would replace a sound case with an older backup.
 * Security/quality: Never taken for an empty or an absent object, so nothing
 *   is written on top of what could not be seen.
 */
export class UnreadableError extends OcflError {
  readonly path: string;
  constructor(path: string) {
    super(`${path}: ${NOT_READABLE}`);
    this.name = 'UnreadableError';
    this.path = path;
  }
}

/**
 * What: A link, a folder or a special file lies in the place of a stored file.
 * Why: Whoever reads a statement must not call it missing or changed then.
 * Security/quality: The file is never read.
 */
export class NotPlainStoredError extends OcflError {
  readonly path: string;
  constructor(message: string, path: string) {
    super(message);
    this.name = 'NotPlainStoredError';
    this.path = path;
  }
}

/**
 * What: The storage holds newer versions of an object, and its root inventory
 *   is two or more versions behind. "folder" is the object's folder.
 * Why: No stopped run of this tool leaves that; an unfinished sync or copy
 *   does. A backup would lose the newer events.
 * Security/quality: Thrown before anything is written; never repaired here,
 *   because the tool cannot know whether the copy is still going on.
 */
export class NewerStepsError extends OcflError {
  readonly folder: string;
  constructor(folder: string) {
    super(`${folder}: newer versions than the root inventory names`);
    this.name = 'NewerStepsError';
    this.folder = folder;
  }
}

/** Said of a part of the storage that could not be read. */
const NOT_READABLE = 'cannot be read';

/**
 * What: Tells whether an error means "could not be read" and not "is not
 *   there" or "is something else".
 * Why: Only then is it open what the storage holds.
 * Security/quality: Named the other way round: every system error that does
 *   not prove an absence counts as unreadable, also ones not known here.
 */
export function isReadFault(error: unknown): boolean {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === 'string' && !['ENOENT', 'ENOTDIR', 'EISDIR', 'ELOOP'].includes(code);
}

/**
 * What: Storing failed after the new version was, or may have been, moved
 *   into its object: what it holds may be saved already. "cause" is the real
 *   reason.
 * Why: Run again, the command could enter the same line twice.
 * Security/quality: Only for errors after the rename was tried; an error
 *   before it stays itself.
 */
export class MaybeSavedError extends OcflError {
  constructor(cause: unknown) {
    super((cause as Error).message);
    this.name = 'MaybeSavedError';
    this.cause = cause;
  }
}

/** Who is told of working folders that could not be deleted, for the command that is running. */
const leftFolderListener = new AsyncLocalStorage<(folder: string, stored: boolean) => void>();

/**
 * What: Runs one command and tells "listener" each working folder that the
 *   command could not delete after its work was done.
 * Why: Such a folder may hold copies of evidence, so the user must know of it,
 *   but it does not make a stored step a failed one ("stored" tells which).
 * Security/quality: Bound to this command only. Changes neither the result
 *   nor the error of the command.
 */
export async function namingLeftFolders<T>(listener: (folder: string, stored: boolean) => void, command: () => Promise<T>): Promise<T> {
  return leftFolderListener.run(listener, command);
}

/**
 * What: Deletes a working folder; if that fails, the running command is told.
 * Why: By then the step is stored or has failed for another reason; either
 *   must stay what the user hears first.
 * Security/quality: Never throws. Only for folders this run made itself.
 */
async function dropWork(folder: string, stored: boolean): Promise<void> {
  await rm(folder, { recursive: true, force: true }).catch(() => leftFolderListener.getStore()?.(folder, stored));
}

/**
 * What: Writes a file and flushes it to the disk.
 * Why: A version must be complete on disk before it is moved into place.
 * Security/quality: Created new ("wx"), never overwrites.
 */
async function writeDurable(file: string, data: Uint8Array | string): Promise<void> {
  await mkdir(dirname(file), { recursive: true });
  const handle = await open(file, 'wx', 0o644);
  try {
    await handle.writeFile(data);
    await handle.sync();
  } finally {
    await handle.close();
  }
}

/**
 * What: Makes an empty storage root with its declaration and the layout
 *   description.
 * Why: First step of a new case.
 * Security/quality: The folder must not exist or be empty.
 */
export async function initStorageRoot(root: string): Promise<void> {
  await mkdir(root, { recursive: true });
  if ((await readdir(root)).length > 0) throw new OcflError(`${root} is not empty`);
  await writeDurable(join(root, OCFL_ROOT_DECLARATION.name), OCFL_ROOT_DECLARATION.text);
  await writeDurable(join(root, 'ocfl_layout.json'), `${JSON.stringify(OCFL_LAYOUT_FILE, null, 2)}\n`);
  await writeDurable(join(root, 'extensions', OCFL_LAYOUT_EXTENSION, 'config.json'), `${JSON.stringify(OCFL_LAYOUT_CONFIG, null, 2)}\n`);
}

/**
 * What: Folder of an object below the root.
 * Why: Readers and writers find an object from its identifier.
 * Security/quality: Built by the layout function only.
 */
export async function objectDir(root: string, id: string): Promise<string> {
  return join(root, ...(await ocflObjectPath(id)).split('/'));
}

/**
 * What: The text of an ordinary file; nothing if it cannot be read.
 * Why: Inventories and digest files are read in many places.
 * Security/quality: A link or a pipe in the place of the file is an error
 *   with a reason of its own, never read (see readPlainFile). So is a file
 *   that is there but cannot be read (UnreadableError).
 */
async function textOf(file: string): Promise<string | undefined> {
  try {
    return Buffer.from(await readPlainFile(file)).toString('utf8');
  } catch (error) {
    if (error instanceof NotPlainFileError) throw new OcflError(error.message);
    if (isReadFault(error)) throw new UnreadableError(file);
    return undefined;
  }
}

/**
 * What: Reads and checks the inventory of an object folder (or of one of
 *   its version folders).
 * Why: Every read and write starts from a checked inventory.
 * Security/quality: The sidecar must name the inventory's digest; the form
 *   must pass inventoryProblems; the id must match when given.
 */
async function readInventoryAt(folder: string, id?: string): Promise<{ inventory: OcflInventory; text: string }> {
  const text = await textOf(join(folder, 'inventory.json'));
  if (text === undefined) throw new OcflError(`${folder}: inventory.json missing`);
  const sidecar = await textOf(join(folder, 'inventory.json.sha256'));
  if (sidecar !== sidecarText(await ocflDigest(text))) throw new OcflError(`${folder}: inventory.json.sha256 does not match`);
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new OcflError(`${folder}: inventory.json is not JSON`);
  }
  const problems = inventoryProblems(value, id);
  if (problems.length > 0) throw new OcflError(`${folder}: ${problems.join('; ')}`);
  return { inventory: value as OcflInventory, text };
}

/** What a stopped run left begun in an object: its inventory, or what is wrong with the new version; or that the root is further behind than any stopped run leaves it. */
type BegunVersion = { readonly inventory: OcflInventory; readonly text: string } | { readonly damage: string } | { readonly newer: true };

/**
 * What: The names in an object's folder; none if there is no such folder.
 * Why: A folder that cannot be read must not pass for an empty object.
 * Security/quality: Read-only; UnreadableError if the system refuses.
 */
async function namesIn(folder: string): Promise<string[]> {
  return readdir(folder).catch((error: unknown) => {
    if (isReadFault(error)) throw new UnreadableError(folder);
    return [];
  });
}

/**
 * What: The text of an object's declaration; nothing if there is none.
 * Why: Reading an object and finishing a step in it both need it first.
 * Security/quality: One that cannot be read is an error (UnreadableError), so
 *   nothing is finished in an object that is only partly seen.
 */
async function declarationOf(folder: string): Promise<string | undefined> {
  const file = join(folder, OCFL_OBJECT_DECLARATION.name);
  return readPlainText(file).catch((error: unknown) => {
    if (isReadFault(error)) throw new UnreadableError(file);
    return undefined;
  });
}

/**
 * What: Tells whether the root files of an object are exactly those of a
 *   version two or more before the newest one ("newest").
 * Why: See NewerStepsError. A stopped run is never more than one behind.
 * Security/quality: Read-only. The root must pass every check of an inventory
 *   and be byte for byte the one of the version it names; otherwise it is
 *   damage with a reason of its own. An empty version folder counts as well:
 *   a sync may make the folders first, and an event added meanwhile would be
 *   lost without a word when the real versions arrive.
 */
async function rootFarBehind(folder: string, newest: number, id?: string): Promise<boolean> {
  if (newest < 3) return false;
  try {
    const { inventory, text } = await readInventoryAt(folder, id);
    return (versionNumber(inventory.head) ?? newest) < newest - 1 && (await textOf(join(folder, inventory.head, 'inventory.json'))) === text;
  } catch (error) {
    if (error instanceof UnreadableError) throw error;
    return false;
  }
}

/**
 * What: Tells whether an object shows a stopped run: a new version moved in
 *   with both root files still the old ones, or the inventory replaced but
 *   not its digest file. Gives the root inventory that is still to be
 *   written, or, if the new version is not whole, the first thing wrong.
 * Why: Finishing it, reading the case and advising the user need the same
 *   answer.
 * Security/quality: Read-only. The newest version's own inventory must be
 *   valid, match its own digest file and name that version as head; it must
 *   keep every earlier version as it was and only add files; and every file
 *   it names must be there with its digest. Finishing a version that lacks
 *   something would lock a log that can still be read. Both root files are
 *   renamed into place, so a stop leaves each of them exactly as it was or
 *   exactly as it should be. Other content, a link or a folder in their place
 *   is no stopped run but a problem that stays. What cannot be read is an
 *   error (UnreadableError), never an answer.
 */
async function begunVersion(folder: string, id?: string): Promise<BegunVersion | undefined> {
  const versions = (await namesIn(folder)).map((n) => versionNumber(n)).filter((n): n is number => n !== undefined);
  if (versions.length === 0) return undefined;
  await declarationOf(folder);
  const number = Math.max(...versions);
  // The content of a root file; null if there is none, undefined if it is no
  // plain file or cannot be read.
  const rootFile = async (name: string): Promise<string | null | undefined> => {
    try {
      return Buffer.from(await readPlainFile(join(folder, name))).toString('utf8');
    } catch (error) {
      if (isReadFault(error)) throw new UnreadableError(join(folder, name));
      return (error as NodeJS.ErrnoException).code === 'ENOENT' ? null : undefined;
    }
  };
  if (await rootFarBehind(folder, number, id)) return { newer: true };
  const root = await rootFile('inventory.json');
  const digest = await rootFile('inventory.json.sha256');
  const inventoryOf = async (n: number): Promise<{ inventory: OcflInventory; text: string }> => {
    const v = await readInventoryAt(join(folder, versionName(n)), id);
    if (v.inventory.head !== versionName(n)) throw new OcflError(`${folder}/${versionName(n)}: inventory names ${v.inventory.head}`);
    return v;
  };
  const before = number === 1 ? undefined : await inventoryOf(number - 1).catch((error: unknown) => {
    if (error instanceof UnreadableError) throw error;
    return undefined;
  });
  if (number > 1 && before === undefined) return undefined;
  // Before the first version is finished there are no root files at all.
  const old = { root: before?.text ?? null, digest: before === undefined ? null : sidecarText(await ocflDigest(before.text)) };
  const untouched = root === old.root && digest === old.digest;
  let latest: Awaited<ReturnType<typeof inventoryOf>>;
  try {
    latest = await inventoryOf(number);
    for (let n = 1; n < number; n += 1) {
      if (JSON.stringify(latest.inventory.versions[versionName(n)]) !== JSON.stringify(before?.inventory.versions[versionName(n)])) throw new OcflError(`${folder}/${versionName(number)}: history of ${versionName(n)} differs`);
    }
    const [change] = versionChanges(latest.inventory);
    if (change !== undefined) throw new OcflError(`${folder}/${versionName(number)}: ${change}`);
  } catch (error) {
    if (error instanceof UnreadableError) throw error;
    // The root still names the version before, so this one can only be a step
    // that is not whole. Otherwise it is damage the check names by itself.
    return untouched ? { damage: (error as Error).message } : undefined;
  }
  if (!untouched && !(root === latest.text && (digest === null || digest === old.digest))) return undefined;
  const damage = await missingContent(folder, latest.inventory);
  return damage === undefined ? latest : { damage };
}

/**
 * What: Names the first file of an object's head version that is missing or
 *   does not have its digest; nothing if all are as they should be.
 * Why: A version may only be finished, or read in place of the root, if all
 *   it names is there.
 * Security/quality: Read-only; ordinary files only, each read whole. A file
 *   that cannot be read is an error (UnreadableError), neither of the two.
 */
async function missingContent(folder: string, inventory: OcflInventory): Promise<string | undefined> {
  for (const entry of headFiles(inventory).values()) {
    const file = join(folder, ...entry.contentPath.split('/'));
    try {
      if ((await ocflDigest(await readPlainFile(file))) !== entry.digest) return `${file}: changed`;
    } catch (error) {
      if (error instanceof NotPlainFileError) return error.message;
      if (isReadFault(error)) throw new UnreadableError(file);
      return `${file}: missing`;
    }
  }
  return undefined;
}

/**
 * What: Refuses to finish a begun version that is not whole, or that is not
 *   the only one the root does not name.
 * Why: Asked before the object's lock is taken and again under it.
 * Security/quality: Throws only; writes nothing.
 */
function finishable(folder: string, begun: BegunVersion): Extract<BegunVersion, { readonly text: string }> {
  if ('newer' in begun) throw new NewerStepsError(folder);
  if ('damage' in begun) throw new DamagedStepError(begun.damage);
  return begun;
}

/**
 * What: Finishes what a stopped run left begun in an object (see
 *   begunVersion).
 * Why: Keeps the object readable without any journal: the newest version
 *   folder holds the complete inventory.
 * Security/quality: Only called under the object's lock. The root files are
 *   replaced with exact copies through new files and rename. A version that
 *   is not whole is refused and nothing is written. Returns true if it
 *   finished one.
 */
async function finishObject(folder: string, stagingRoot: string, id?: string): Promise<boolean> {
  const begun = await begunVersion(folder, id);
  if (begun === undefined) return false;
  await replaceRootInventory(folder, stagingRoot, finishable(folder, begun).text);
  return true;
}

/**
 * What: Holds an exclusive lock on one object while a version is added.
 * Why: Two runs adding to the same object at once must not build on the
 *   same head.
 * Security/quality: A lock file created "must not exist" in the staging
 *   folder; one older than a minute is taken as left by a stopped run.
 *   Exported for tests; the file steps can be replaced there.
 */
export async function withObjectLock<T>(stagingRoot: string, id: string, work: () => Promise<T>, fs: LockFs = NODE_LOCK_FS): Promise<T> {
  await mkdir(stagingRoot, { recursive: true, mode: 0o700 });
  const lock = join(stagingRoot, `lock-${await ocflDigest(id)}`);
  const held = `${process.pid} ${randomUUID()}`;
  await takeLock(fs, lock, held, 0o600, async (tries) => {
    const age = await stat(lock).then((x) => Date.now() - x.mtimeMs, () => 0);
    if (age > 60_000) return true;
    if (tries > 400) throw new OcflError(`${id} is being changed by another run`);
    return false;
  });
  try {
    return await work();
  } finally {
    await freeLock(fs, lock, held);
  }
}

/**
 * What: Removes folders in the staging area that a stopped run left.
 * Why: They may hold copies of evidence (even a private record) outside
 *   the storage.
 * Security/quality: Only folders older than an hour (a run still going is
 *   younger); lock files are left to withObjectLock.
 */
async function cleanStaging(stagingRoot: string): Promise<void> {
  for (const name of await readdir(stagingRoot).catch(() => [] as string[])) {
    if (name.startsWith('lock-')) continue;
    const full = join(stagingRoot, name);
    const age = await stat(full).then((x) => Date.now() - x.mtimeMs, () => 0);
    if (age > 60 * 60 * 1000) await rm(full, { recursive: true, force: true });
  }
}

/**
 * What: Flushes a folder's entry list to the disk.
 * Why: After a rename, the new name must survive a power loss.
 * Security/quality: Best effort; systems that cannot open folders skip it.
 */
async function syncFolder(folder: string): Promise<void> {
  const handle = await open(folder, 'r').catch(() => undefined);
  if (handle === undefined) return;
  await handle.sync().catch(() => undefined);
  await handle.close();
}

/**
 * What: Replaces an object's root inventory and sidecar.
 * Why: The last step of adding a version.
 * Security/quality: New files in the staging folder, flushed, then
 *   renamed over the old ones (inventory first, then sidecar).
 */
async function replaceRootInventory(folder: string, stagingRoot: string, text: string, steps: VersionSteps = {}): Promise<void> {
  const tmp = join(stagingRoot, randomUUID());
  let stored = false;
  try {
    await writeDurable(join(tmp, 'inventory.json'), text);
    await writeDurable(join(tmp, 'inventory.json.sha256'), sidecarText(await ocflDigest(text)));
    await rename(join(tmp, 'inventory.json'), join(folder, 'inventory.json'));
    await steps.inventoryPlaced?.();
    await rename(join(tmp, 'inventory.json.sha256'), join(folder, 'inventory.json.sha256'));
    await syncFolder(folder);
    stored = true;
  } finally {
    await dropWork(tmp, stored);
  }
}

/**
 * What: Tells whether an object folder was made but holds no version yet: it
 *   is empty, or its only entry is the object declaration, complete or cut
 *   short.
 * Why: A run stopped before the first version was moved in leaves this
 *   behind. Nothing is stored there, so the object counts as not made yet;
 *   otherwise its capture could never be added again.
 * Security/quality: Read-only and narrow: the folder and the declaration
 *   must be real ones (no links), and a cut-short declaration must be the
 *   beginning of the right one. Anything else is not taken for a stopped run.
 */
async function isUnstarted(folder: string): Promise<boolean> {
  const name = OCFL_OBJECT_DECLARATION.name;
  try {
    if (!(await lstat(folder)).isDirectory()) return false;
    const entries = await readdir(folder);
    if (entries.length === 0) return true;
    const file = join(folder, name);
    if (entries.length > 1 || entries[0] !== name) return false;
    const info = await lstat(file);
    if (!info.isFile() || info.size > OCFL_OBJECT_DECLARATION.text.length) return false;
    return OCFL_OBJECT_DECLARATION.text.startsWith(Buffer.from(await readPlainFile(file)).toString('latin1'));
  } catch {
    return false;
  }
}

/**
 * What: Reads the checked head inventory of an object. A writer ("finish")
 *   finishes a stopped version first; a reader takes the inventory of such a
 *   version without writing anything.
 * Why: Entry point for reading and writing an object. What a stopped run
 *   saved is part of the case, and a reader must be able to check all of it.
 * Security/quality: The root inventory must be byte for byte the
 *   inventory of the head version (OCFL rule). In place of the root only a
 *   version is read that begunVersion found whole; with one that is not, a
 *   reader stays with the root. What is there but cannot be read is an error
 *   (UnreadableError) and never counts as "no such object".
 */
export async function readObject(root: string, id: string, stagingRoot: string, finish = false): Promise<OcflInventory | undefined> {
  const folder = await objectDir(root, id);
  if (await isUnstarted(folder)) return undefined;
  const declared = await declarationOf(folder);
  if (declared === undefined) {
    // A writer never adds to a place that holds something else.
    if (finish && (await lstat(folder).then(() => true, (error: NodeJS.ErrnoException) => error.code !== 'ENOENT'))) throw new OcflError(`${folder}: bad object declaration`);
    return undefined;
  }
  if (declared !== OCFL_OBJECT_DECLARATION.text) throw new OcflError(`${folder}: bad object declaration`);
  // Only writers finish a stopped version; readers (check, search, report)
  // never change the storage and report what they find.
  if (finish) await finishObject(folder, stagingRoot, id);
  else {
    const begun = await begunVersion(folder, id);
    if (begun !== undefined && 'inventory' in begun) return begun.inventory;
  }
  const { inventory, text } = await readInventoryAt(folder, id);
  const headText = await textOf(join(folder, inventory.head, 'inventory.json'));
  if (headText !== text) throw new OcflError(`${folder}: root inventory differs from ${inventory.head}`);
  return inventory;
}

/**
 * What: Finishes what a stopped run left begun in an object, if there is
 *   anything; tells whether it did.
 * Why: Readers never finish it, so every step that writes into a case asks
 *   for this before it reads the case.
 * Security/quality: Under the object's lock and judged there anew. Without a
 *   begun step nothing is written, not even a lock. A step that is not whole
 *   is refused (DamagedStepError), as is a root that is further behind
 *   (NewerStepsError) and what cannot be read (UnreadableError).
 */
export async function finishVersion(root: string, id: string, stagingRoot: string): Promise<boolean> {
  const folder = await objectDir(root, id);
  const begun = await begunVersion(folder, id);
  if (begun === undefined) return false;
  finishable(folder, begun);
  return withObjectLock(stagingRoot, id, () => finishObject(folder, stagingRoot, id));
}

/**
 * What: Told by addVersion how far a new version has come.
 * Why: Giving a case its signing key may take the key file back only while
 *   no version that needs it can be in the object.
 * Security/quality: "mayExist" is called in the same turn as the rename, so
 *   no stop signal is handled in between. It is also called when the rename
 *   failed and the version is not provably absent.
 */
export interface VersionSteps {
  /** After the folder of a new object is made, before its declaration is there. */
  readonly folderMade?: () => Promise<void>;
  /** After a new object is declared, before its first version is moved in. */
  readonly declared?: () => Promise<void>;
  readonly mayExist?: () => void;
  /** After the rename, before the root inventory is replaced. */
  readonly moved?: () => Promise<void>;
  /** After the root inventory is replaced, before its digest file is. */
  readonly inventoryPlaced?: () => Promise<void>;
}

/**
 * What: Moves a finished version folder into its object and calls "mayExist".
 * Why: See VersionSteps.
 * Security/quality: Synchronous on purpose. A failed rename counts as "not
 *   there" only if the system says that the name does not exist.
 */
function moveVersion(from: string, to: string, mayExist: () => void): void {
  try {
    renameSync(from, to);
  } catch (error) {
    let absent = false;
    try {
      lstatSync(to);
    } catch (e) {
      absent = (e as NodeJS.ErrnoException).code === 'ENOENT';
    }
    if (!absent) mayExist();
    throw error;
  }
  mayExist();
}

/**
 * What: Adds a version to an object (making the object if it is new) with
 *   the given files; every file of the head stays.
 * Why: Every step of a case is one version.
 * Security/quality: See the module comment. Under a lock per object; the
 *   head must still be the one the caller built on (`expectHead`: a
 *   version name, null for "no object yet", undefined for "any"), and the
 *   new version may only add logical paths, so two runs can never replace
 *   each other's line. "steps" is told how far it came. An error after the
 *   version was, or may have been, moved in is a MaybeSavedError; a working
 *   folder that cannot be deleted is no error (see namingLeftFolders).
 *   Returns the new inventory.
 */
export async function addVersion(root: string, id: string, files: VersionFiles, now: Date, stagingRoot: string, expectHead?: string | null, steps: VersionSteps = {}): Promise<OcflInventory> {
  if (files.size === 0) throw new OcflError('a version needs at least one file');
  return withObjectLock(stagingRoot, id, () => addVersionLocked(root, id, files, now, stagingRoot, expectHead, steps));
}

/**
 * What: addVersion under its lock.
 * Why: Kept apart so the lock always wraps the whole step.
 * Security/quality: See addVersion.
 */
async function addVersionLocked(root: string, id: string, files: VersionFiles, now: Date, stagingRoot: string, expectHead: string | null | undefined, steps: VersionSteps): Promise<OcflInventory> {
  await cleanStaging(stagingRoot);
  const folder = await objectDir(root, id);
  const previous = await readObject(root, id, stagingRoot, true);
  if (expectHead !== undefined && (previous?.head ?? null) !== expectHead) throw new OcflError(`${id} changed while this step was prepared (another run); nothing was written`);
  const { inventory, toWrite } = await nextInventory(previous, id, files, now);
  const text = inventoryText(inventory);
  const work = join(stagingRoot, randomUUID());
  let mayExist = false;
  let stored = false;
  try {
    const vdir = join(work, inventory.head);
    for (const f of toWrite) await writeDurable(join(work, ...f.contentPath.split('/')), f.data);
    await writeDurable(join(vdir, 'inventory.json'), text);
    await writeDurable(join(vdir, 'inventory.json.sha256'), sidecarText(await ocflDigest(text)));
    if (previous === undefined) {
      await mkdir(folder, { recursive: true });
      await steps.folderMade?.();
      // Written aside and renamed, so a stop never leaves half of it; the
      // rename also replaces one that an earlier version cut short.
      if (!(await isUnstarted(folder))) throw new OcflError(`${folder}: changed while this step was prepared; nothing was written`);
      await writeDurable(join(work, OCFL_OBJECT_DECLARATION.name), OCFL_OBJECT_DECLARATION.text);
      await rename(join(work, OCFL_OBJECT_DECLARATION.name), join(folder, OCFL_OBJECT_DECLARATION.name));
      await steps.declared?.();
    }
    // One rename moves the complete version into the object.
    if (await stat(join(folder, inventory.head)).then(() => true, () => false)) throw new DamagedStepError(`${folder}/${inventory.head}`);
    moveVersion(vdir, join(folder, inventory.head), () => {
      mayExist = true;
      steps.mayExist?.();
    });
    await steps.moved?.();
    await syncFolder(folder);
    await replaceRootInventory(folder, stagingRoot, text, steps);
    stored = true;
  } catch (error) {
    throw mayExist ? new MaybeSavedError(error) : error;
  } finally {
    await dropWork(work, stored);
  }
  return inventory;
}

/**
 * What: Reads one file of an object's head version by its logical path.
 * Why: Commands read evidence by name, not by storage path.
 * Security/quality: The bytes must have the digest the inventory names;
 *   a changed file is an error, never returned.
 */
export async function readHeadFile(root: string, id: string, inventory: OcflInventory, logical: string): Promise<Uint8Array | undefined> {
  const entry = headFiles(inventory).get(logical);
  if (entry === undefined) return undefined;
  const folder = await objectDir(root, id);
  const parts = entry.contentPath.split('/');
  const file = join(folder, ...parts);
  // A statement behind a linked folder is as unknown as a linked statement:
  // what is missing at the other place is not missing in this case.
  if (logical.startsWith('signatures/')) {
    for (let n = 1; n < parts.length; n += 1) {
      if (await lstat(join(folder, ...parts.slice(0, n))).then((s) => !s.isDirectory(), () => false)) throw new NotPlainStoredError(`${id}: ${logical} does not lie in a real folder`, join(folder, ...parts.slice(0, n)));
    }
  }
  // Plain files only: a link, a pipe or a device is never read.
  const data = await readPlainFile(file).catch((error: unknown) => {
    if (error instanceof NotPlainFileError) throw new NotPlainStoredError(`${id}: ${logical} is not a plain file`, file);
    throw isReadFault(error) ? new UnreadableError(file) : error;
  });
  if ((await ocflDigest(data)) !== entry.digest) throw new OcflError(`${id}: ${logical} changed (digest does not match the inventory)`);
  return data;
}

/** Result of checking a whole storage root. */
export interface OcflCheck {
  readonly ok: boolean;
  /** Object identifiers found. */
  readonly objects: readonly string[];
  readonly problems: readonly string[];
  /** Objects a stopped run left begun, also those without any version yet; each also has a problem. */
  readonly begun: readonly BegunObject[];
  /** Objects whose newest version is not whole and was never finished; each also has a problem. */
  readonly damaged: readonly { readonly id?: string; readonly detail: string }[];
  /** Files and object folders that could not be read; each also has a problem. */
  readonly unreadable: readonly { readonly id?: string; readonly path: string }[];
  /** Objects whose root inventory is two or more versions behind (see NewerStepsError); each also has a problem. */
  readonly newer: readonly { readonly id?: string; readonly folder: string }[];
}

/** What a check of the storage collects about its objects, besides the problems. */
interface ObjectNotes {
  readonly begun: BegunObject[];
  readonly damaged: Array<{ id?: string; detail: string }>;
  readonly unreadable: Array<{ id?: string; path: string }>;
  readonly newer: Array<{ id?: string; folder: string }>;
}

/**
 * What: Checks a storage root as OCFL 1.1 requires, as far as this tool
 *   writes it: declarations, layout, every object's inventories and
 *   sidecars, every content file against its digest, nothing extra.
 * Why: "case check" must show any change to the stored bytes, also of
 *   versions the case log does not name.
 * Security/quality: Links are reported, never followed while walking;
 *   reads every file once; reports instead of stopping at the first
 *   problem. Only a folder that cannot be listed stops it, unless it is an
 *   object's own: what is below would stay unseen.
 */
export async function checkStorageRoot(root: string): Promise<OcflCheck> {
  const problems: string[] = [];
  const objects: string[] = [];
  const notes: ObjectNotes = { begun: [], damaged: [], unreadable: [], newer: [] };
  const declared = await readPlainText(join(root, OCFL_ROOT_DECLARATION.name)).catch(() => undefined);
  if (declared !== OCFL_ROOT_DECLARATION.text) problems.push('storage root declaration missing or wrong');
  const layout = await readPlainText(join(root, 'ocfl_layout.json')).catch(() => undefined);
  let layoutName: unknown;
  try {
    layoutName = layout === undefined ? undefined : (JSON.parse(layout) as { extension?: unknown }).extension;
  } catch {
    layoutName = undefined;
  }
  if (layoutName !== OCFL_LAYOUT_EXTENSION) problems.push('ocfl_layout.json missing or names another layout');
  // Only the layout's own configuration may sit under extensions/.
  const extensionFiles = await readdir(join(root, 'extensions'), { recursive: true, withFileTypes: true }).catch(() => []);
  const expected = join(root, 'extensions', OCFL_LAYOUT_EXTENSION, 'config.json');
  for (const e of extensionFiles) if (!e.isDirectory() && join(e.parentPath, e.name) !== expected) problems.push(`${join(e.parentPath, e.name)}: does not belong under extensions/`);
  await plainFilesOnly(join(expected, '..'), ['config.json'], problems);
  const config = await readPlainText(expected).catch(() => undefined);
  if (config !== `${JSON.stringify(OCFL_LAYOUT_CONFIG, null, 2)}\n`) problems.push('layout configuration missing or changed');
  const walk = async (dir: string, depth: number): Promise<void> => {
    for (const name of (await readdir(dir)).sort()) {
      const full = join(dir, name);
      const info = await lstat(full);
      if (info.isSymbolicLink()) {
        problems.push(`${full}: link`);
        continue;
      }
      if (depth === 0 && name === 'extensions') continue;
      if (depth === 0 && (name === OCFL_ROOT_DECLARATION.name || name === 'ocfl_layout.json' || name === 'ocfl_1.1.md')) {
        if (!info.isFile()) problems.push(`${full}: ${NOT_PLAIN}`);
        continue;
      }
      if (!info.isDirectory()) {
        problems.push(`${full}: file outside any object`);
        continue;
      }
      const marked = await stat(join(full, OCFL_OBJECT_DECLARATION.name)).then(() => true, (error: unknown) => (isReadFault(error) ? undefined : false));
      if (marked === true) {
        const before = problems.length;
        await checkObject(root, full, problems, objects, notes);
        // A step left begun always shows as a problem; only then is it asked for.
        if (problems.length > before) await noteBegun(root, full, problems, notes);
      }
      else if (depth < 3) await walk(full, depth + 1);
      else if (marked === undefined) await noteUnreadable(root, full, full, problems, notes);
      else {
        problems.push(`${full}: folder outside any object`);
        await noteBegun(root, full, problems, notes);
      }
    }
  };
  await walk(root, 0);
  return { ok: problems.length === 0, objects, problems, ...notes };
}

/** An object a stopped run left begun. */
export interface BegunObject {
  readonly id: string;
  readonly folder: string;
  /** What its newest version holds; missing if there is no version yet. */
  readonly inventory?: OcflInventory;
}

/**
 * What: The identifier in the name of an object's folder, if the folder is
 *   where the layout puts that object.
 * Why: Without a readable inventory the name is all there is.
 * Security/quality: Pure but for the layout function; a folder that lies in
 *   the wrong place names nothing.
 */
async function idOfFolder(root: string, folder: string): Promise<string | undefined> {
  try {
    const named = decodeURIComponent(basename(folder));
    return named !== '' && (await objectDir(root, named)) === folder ? named : undefined;
  } catch {
    return undefined;
  }
}

/**
 * What: Notes a file or folder of an object that could not be read, once.
 * Why: Part of checkStorageRoot; the user is told to look at rights and drive.
 * Security/quality: Also a problem, so the case never passes its check.
 */
async function noteUnreadable(root: string, folder: string, path: string, problems: string[], notes: ObjectNotes): Promise<void> {
  if (notes.unreadable.some((u) => u.path === path)) return;
  const id = await idOfFolder(root, folder);
  notes.unreadable.push({ ...(id === undefined ? {} : { id }), path });
  const problem = `${path}: ${NOT_READABLE}`;
  if (!problems.includes(problem)) problems.push(problem);
}

/**
 * What: Notes an object as "begun" if a stopped run left it begun, as
 *   "damaged" if its newest version was never finished and is not whole, or
 *   as "newer" if its root inventory is further behind.
 * Why: Part of checkStorageRoot; the check can then say what to do.
 * Security/quality: Read-only. Without a version, the identifier is only in
 *   the folder's name. Either way it must belong to this very place, or
 *   nothing could ever finish it.
 */
async function noteBegun(root: string, folder: string, problems: string[], notes: ObjectNotes): Promise<void> {
  let found: BegunVersion | undefined;
  try {
    found = await begunVersion(folder);
  } catch (error) {
    if (!(error instanceof UnreadableError)) throw error;
    return noteUnreadable(root, folder, error.path, problems, notes);
  }
  const named = await idOfFolder(root, folder);
  const id = named === undefined ? {} : { id: named };
  if (found !== undefined && 'newer' in found) notes.newer.push({ ...id, folder });
  else if (found !== undefined && 'damage' in found) notes.damaged.push({ ...id, detail: found.damage });
  else if (found !== undefined) {
    if (found.inventory.id === named) notes.begun.push({ id: named, folder, inventory: found.inventory });
  } else if (named !== undefined && (await isUnstarted(folder))) notes.begun.push({ id: named, folder });
}

/**
 * What: Tells whether the newest version of an object holds exactly the
 *   files its inventory names, each with the right digest.
 * Why: The check may point to stored files only if they are whole.
 * Security/quality: Read-only; a link, a further file or any read error
 *   counts as "no".
 */
export async function isWhole(root: string, id: string, inventory: OcflInventory): Promise<boolean> {
  try {
    const named = new Set<string>();
    for (const [logical, entry] of headFiles(inventory)) {
      await readHeadFile(root, id, inventory, logical);
      named.add(entry.contentPath);
    }
    const start = `${inventory.head}/content`;
    const folder = await objectDir(root, id);
    const found = await readdir(join(folder, ...start.split('/')), { recursive: true, withFileTypes: true });
    return found.every((e) => e.isDirectory() || named.has(relative(folder, join(e.parentPath, e.name)).split(sep).join('/')));
  } catch {
    return false;
  }
}

/**
 * What: Reports each named file of a folder that is there but is no ordinary
 *   file.
 * Why: Reading follows a link, so a file moved out of the case would pass
 *   every digest: its bytes are right as long as the other place keeps them.
 * Security/quality: Asked with lstat, never followed. A missing file is not
 *   reported here; whoever reads it does.
 */
async function plainFilesOnly(folder: string, names: readonly string[], problems: string[]): Promise<void> {
  for (const name of names) {
    const info = await lstat(join(folder, name)).catch(() => undefined);
    if (info !== undefined && !info.isFile()) problems.push(`${join(folder, name)}: ${NOT_PLAIN}`);
  }
}

/** The two files every object and every version has at its top. */
const INVENTORY_FILES = ['inventory.json', 'inventory.json.sha256'] as const;

/**
 * What: Checks one object folder.
 * Why: Part of checkStorageRoot.
 * Security/quality: The folder must sit where the layout puts its id; each
 *   version folder holds only its inventory, sidecar and content; every
 *   content file is in the manifest with the right digest, and every
 *   manifest path exists. Inventories, digest files and the declaration
 *   must be ordinary files, or part of the case would lie elsewhere. What
 *   cannot be read is noted as that, never as missing or changed.
 */
async function checkObject(root: string, folder: string, problems: string[], objects: string[], notes: ObjectNotes): Promise<void> {
  await plainFilesOnly(folder, [...INVENTORY_FILES, OCFL_OBJECT_DECLARATION.name], problems);
  let inventory: OcflInventory;
  let rootText: string;
  try {
    ({ inventory, text: rootText } = await readInventoryAt(folder));
  } catch (error) {
    if (error instanceof UnreadableError) return noteUnreadable(root, folder, error.path, problems, notes);
    // A link or a folder in the place of the inventory is named already.
    if (!problems.includes((error as Error).message)) problems.push((error as Error).message);
    return;
  }
  objects.push(inventory.id);
  if ((await objectDir(root, inventory.id)) !== folder) problems.push(`${folder}: not where the layout puts ${inventory.id}`);
  // Nothing stored may change: every version keeps every file of the one
  // before, unchanged.
  for (const p of versionChanges(inventory)) problems.push(`${inventory.id}: ${p}`);
  const declaration = await readPlainText(join(folder, OCFL_OBJECT_DECLARATION.name)).catch((error: unknown) => (isReadFault(error) ? undefined : ''));
  if (declaration === undefined) await noteUnreadable(root, folder, join(folder, OCFL_OBJECT_DECLARATION.name), problems, notes);
  else if (declaration !== OCFL_OBJECT_DECLARATION.text) problems.push(`${folder}: bad object declaration`);
  const head = versionNumber(inventory.head) ?? 0;
  const seen = new Set<string>();
  for (const name of await readdir(folder)) {
    if (['inventory.json', 'inventory.json.sha256', OCFL_OBJECT_DECLARATION.name].includes(name)) continue;
    const n = versionNumber(name);
    if (n === undefined || n > head || !(await lstat(join(folder, name))).isDirectory()) {
      problems.push(`${folder}/${name}: does not belong in the object`);
      continue;
    }
    try {
      const v = await readInventoryAt(join(folder, name), inventory.id);
      if (n === head && v.text !== rootText) problems.push(`${folder}/${name}: inventory differs from the root inventory`);
      // Each version's own inventory must tell the same history as the root.
      for (let k = 1; k <= n; k += 1) if (JSON.stringify(v.inventory.versions[versionName(k)]) !== JSON.stringify(inventory.versions[versionName(k)])) problems.push(`${folder}/${name}: history of ${versionName(k)} differs from the root inventory`);
    } catch (error) {
      if (error instanceof UnreadableError) await noteUnreadable(root, folder, error.path, problems, notes);
      else if (!problems.includes((error as Error).message)) problems.push((error as Error).message);
    }
    const walk = async (dir: string, rel: string): Promise<void> => {
      for (const entry of await readdir(dir)) {
        const full = join(dir, entry);
        const path = `${rel}/${entry}`;
        const info = await lstat(full);
        if (info.isSymbolicLink()) problems.push(`${full}: link`);
        else if (info.isDirectory()) await walk(full, path);
        else seen.add(path);
      }
    };
    for (const entry of await readdir(join(folder, name))) {
      if (entry === 'inventory.json' || entry === 'inventory.json.sha256') continue;
      if (entry !== 'content') problems.push(`${folder}/${name}/${entry}: does not belong in the version`);
      else if (await stat(join(folder, name, 'content')).then((s) => s.isDirectory(), isReadFault)) await walk(join(folder, name, 'content'), `${name}/content`);
      else problems.push(`${folder}/${name}/content: not a folder`);
    }
  }
  for (let n = 1; n <= head; n += 1) if (!(await stat(join(folder, versionName(n))).then((s) => s.isDirectory(), () => false))) problems.push(`${folder}: ${versionName(n)} missing`);
  const listed = new Set<string>();
  for (const [digest, paths] of Object.entries(inventory.manifest)) {
    for (const p of paths) {
      listed.add(p);
      const file = join(folder, ...p.split('/'));
      const data = await readPlainFile(file).catch((error: unknown) => (error instanceof NotPlainFileError ? null : isReadFault(error) ? file : undefined));
      if (typeof data === 'string') await noteUnreadable(root, folder, file, problems, notes);
      else if (data === null) problems.push(`${inventory.id}: ${p}: ${NOT_PLAIN}`);
      else if (data === undefined) problems.push(`${inventory.id}: ${p} missing`);
      else if ((await ocflDigest(data)) !== digest) problems.push(`${inventory.id}: ${p} changed`);
    }
  }
  for (const p of seen) if (!listed.has(p)) problems.push(`${inventory.id}: ${p} not in the manifest`);
}
