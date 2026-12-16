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

import { randomUUID } from 'node:crypto';
import { lstat, mkdir, open, readdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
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
 * What: Reads and checks the inventory of an object folder (or of one of
 *   its version folders).
 * Why: Every read and write starts from a checked inventory.
 * Security/quality: The sidecar must name the inventory's digest; the form
 *   must pass inventoryProblems; the id must match when given.
 */
async function readInventoryAt(folder: string, id?: string): Promise<{ inventory: OcflInventory; text: string }> {
  const text = await readFile(join(folder, 'inventory.json'), 'utf8').catch(() => undefined);
  if (text === undefined) throw new OcflError(`${folder}: inventory.json missing`);
  const sidecar = await readFile(join(folder, 'inventory.json.sha256'), 'utf8').catch(() => '');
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

/**
 * What: Finishes a version that was moved into the object but whose root
 *   inventory was not yet replaced (a run stopped in between).
 * Why: Keeps the object readable without any journal: the newest version
 *   folder holds the complete inventory.
 * Security/quality: Only if the newest version folder's inventory is valid
 *   and names that version as head; the root files are replaced with exact
 *   copies through new files and rename. Returns true if it finished one.
 */
async function finishObject(folder: string, stagingRoot: string, id?: string): Promise<boolean> {
  const versions = (await readdir(folder).catch(() => [] as string[])).map((n) => versionNumber(n)).filter((n): n is number => n !== undefined);
  if (versions.length === 0) return false;
  const newest = versionName(Math.max(...versions));
  const root = await readFile(join(folder, 'inventory.json'), 'utf8').catch(() => undefined);
  const latest = await readInventoryAt(join(folder, newest), id).catch(() => undefined);
  if (latest === undefined || latest.inventory.head !== newest) return false;
  const rootSidecar = await readFile(join(folder, 'inventory.json.sha256'), 'utf8').catch(() => undefined);
  if (root === latest.text && rootSidecar === sidecarText(await ocflDigest(latest.text))) return false;
  // Only the very next version, which keeps every earlier version exactly
  // as the root inventory has it and only adds files, is finished; any
  // other leftover stays a problem for the check to report.
  let current: OcflInventory | undefined;
  try {
    current = root === undefined ? undefined : (JSON.parse(root) as OcflInventory);
  } catch {
    current = undefined;
  }
  const currentHead = current === undefined ? 0 : (versionNumber(current.head) ?? -1);
  if (versionNumber(newest) !== currentHead + 1) return false;
  for (let n = 1; n <= currentHead; n += 1) {
    if (JSON.stringify(latest.inventory.versions[versionName(n)]) !== JSON.stringify(current?.versions[versionName(n)])) return false;
  }
  if (versionChanges(latest.inventory).length > 0) return false;
  await replaceRootInventory(folder, stagingRoot, latest.text);
  return true;
}

/**
 * What: Holds an exclusive lock on one object while a version is added.
 * Why: Two runs adding to the same object at once must not build on the
 *   same head.
 * Security/quality: A lock file created "must not exist" in the staging
 *   folder; one older than a minute is taken as left by a stopped run.
 */
async function withObjectLock<T>(stagingRoot: string, id: string, work: () => Promise<T>): Promise<T> {
  await mkdir(stagingRoot, { recursive: true, mode: 0o700 });
  const lock = join(stagingRoot, `lock-${await ocflDigest(id)}`);
  for (let i = 0; ; i += 1) {
    try {
      await writeFile(lock, String(process.pid), { flag: 'wx', mode: 0o600 });
      break;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      const age = await stat(lock).then((x) => Date.now() - x.mtimeMs, () => 0);
      if (age > 60_000) await rm(lock, { force: true });
      else if (i > 400) throw new OcflError(`${id} is being changed by another run`);
      else await new Promise((r) => setTimeout(r, 25));
    }
  }
  try {
    return await work();
  } finally {
    await rm(lock, { force: true });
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
async function replaceRootInventory(folder: string, stagingRoot: string, text: string): Promise<void> {
  const tmp = join(stagingRoot, randomUUID());
  await writeDurable(join(tmp, 'inventory.json'), text);
  await writeDurable(join(tmp, 'inventory.json.sha256'), sidecarText(await ocflDigest(text)));
  await rename(join(tmp, 'inventory.json'), join(folder, 'inventory.json'));
  await rename(join(tmp, 'inventory.json.sha256'), join(folder, 'inventory.json.sha256'));
  await syncFolder(folder);
  await rm(tmp, { recursive: true, force: true });
}

/**
 * What: Reads the checked head inventory of an object, finishing a
 *   stopped version first.
 * Why: Entry point for reading and writing an object.
 * Security/quality: The root inventory must be byte for byte the
 *   inventory of the head version (OCFL rule).
 */
export async function readObject(root: string, id: string, stagingRoot: string, finish = false): Promise<OcflInventory | undefined> {
  const folder = await objectDir(root, id);
  const declared = await readFile(join(folder, OCFL_OBJECT_DECLARATION.name), 'utf8').catch(() => undefined);
  if (declared === undefined) return undefined;
  if (declared !== OCFL_OBJECT_DECLARATION.text) throw new OcflError(`${folder}: bad object declaration`);
  // Only writers finish a stopped version; readers (check, search, report)
  // never change the storage and report what they find.
  if (finish) await finishObject(folder, stagingRoot, id);
  const { inventory, text } = await readInventoryAt(folder, id);
  const headText = await readFile(join(folder, inventory.head, 'inventory.json'), 'utf8').catch(() => undefined);
  if (headText !== text) throw new OcflError(`${folder}: root inventory differs from ${inventory.head}`);
  return inventory;
}

/**
 * What: Adds a version to an object (making the object if it is new) with
 *   the given files; every file of the head stays.
 * Why: Every step of a case is one version.
 * Security/quality: See the module comment. Under a lock per object; the
 *   head must still be the one the caller built on (`expectHead`: a
 *   version name, null for "no object yet", undefined for "any"), and the
 *   new version may only add logical paths, so two runs can never replace
 *   each other's line. Returns the new inventory.
 */
export async function addVersion(root: string, id: string, files: VersionFiles, now: Date, stagingRoot: string, expectHead?: string | null): Promise<OcflInventory> {
  if (files.size === 0) throw new OcflError('a version needs at least one file');
  return withObjectLock(stagingRoot, id, () => addVersionLocked(root, id, files, now, stagingRoot, expectHead));
}

/**
 * What: addVersion under its lock.
 * Why: Kept apart so the lock always wraps the whole step.
 * Security/quality: See addVersion.
 */
async function addVersionLocked(root: string, id: string, files: VersionFiles, now: Date, stagingRoot: string, expectHead: string | null | undefined): Promise<OcflInventory> {
  await cleanStaging(stagingRoot);
  const folder = await objectDir(root, id);
  const previous = await readObject(root, id, stagingRoot, true);
  if (expectHead !== undefined && (previous?.head ?? null) !== expectHead) throw new OcflError(`${id} changed while this step was prepared (another run); nothing was written`);
  const { inventory, toWrite } = await nextInventory(previous, id, files, now);
  const text = inventoryText(inventory);
  const work = join(stagingRoot, randomUUID());
  try {
    const vdir = join(work, inventory.head);
    for (const f of toWrite) await writeDurable(join(work, ...f.contentPath.split('/')), f.data);
    await writeDurable(join(vdir, 'inventory.json'), text);
    await writeDurable(join(vdir, 'inventory.json.sha256'), sidecarText(await ocflDigest(text)));
    if (previous === undefined) {
      await mkdir(folder, { recursive: true });
      await writeFile(join(folder, OCFL_OBJECT_DECLARATION.name), OCFL_OBJECT_DECLARATION.text, { flag: 'wx', mode: 0o644 }).catch((error: NodeJS.ErrnoException) => {
        if (error.code !== 'EEXIST') throw error;
      });
    }
    // One rename moves the complete version into the object.
    if (await stat(join(folder, inventory.head)).then(() => true, () => false)) throw new OcflError(`${folder}/${inventory.head} exists already`);
    await rename(vdir, join(folder, inventory.head));
    await syncFolder(folder);
    await replaceRootInventory(folder, stagingRoot, text);
  } finally {
    await rm(work, { recursive: true, force: true });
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
  const file = join(await objectDir(root, id), ...entry.contentPath.split('/'));
  // Plain files only: a link, a pipe or a device is never read.
  if (!(await lstat(file)).isFile()) throw new OcflError(`${id}: ${logical} is not a plain file`);
  const data = new Uint8Array(await readFile(file));
  if ((await ocflDigest(data)) !== entry.digest) throw new OcflError(`${id}: ${logical} changed (digest does not match the inventory)`);
  return data;
}

/** Result of checking a whole storage root. */
export interface OcflCheck {
  readonly ok: boolean;
  /** Object identifiers found. */
  readonly objects: readonly string[];
  readonly problems: readonly string[];
}

/**
 * What: Checks a storage root as OCFL 1.1 requires, as far as this tool
 *   writes it: declarations, layout, every object's inventories and
 *   sidecars, every content file against its digest, nothing extra.
 * Why: "case check" must show any change to the stored bytes, also of
 *   versions the case log does not name.
 * Security/quality: Links are reported, never followed while walking;
 *   reads every file once; reports instead of stopping at the first
 *   problem.
 */
export async function checkStorageRoot(root: string): Promise<OcflCheck> {
  const problems: string[] = [];
  const objects: string[] = [];
  const declared = await readFile(join(root, OCFL_ROOT_DECLARATION.name), 'utf8').catch(() => undefined);
  if (declared !== OCFL_ROOT_DECLARATION.text) problems.push('storage root declaration missing or wrong');
  const layout = await readFile(join(root, 'ocfl_layout.json'), 'utf8').catch(() => undefined);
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
  const config = await readFile(expected, 'utf8').catch(() => undefined);
  if (config !== `${JSON.stringify(OCFL_LAYOUT_CONFIG, null, 2)}\n`) problems.push('layout configuration missing or changed');
  const walk = async (dir: string, depth: number): Promise<void> => {
    for (const name of (await readdir(dir)).sort()) {
      const full = join(dir, name);
      const info = await lstat(full);
      if (info.isSymbolicLink()) {
        problems.push(`${full}: link`);
        continue;
      }
      if (depth === 0 && (name === OCFL_ROOT_DECLARATION.name || name === 'ocfl_layout.json' || name === 'extensions' || name === 'ocfl_1.1.md')) continue;
      if (!info.isDirectory()) {
        problems.push(`${full}: file outside any object`);
        continue;
      }
      if (await stat(join(full, OCFL_OBJECT_DECLARATION.name)).then(() => true, () => false)) await checkObject(root, full, problems, objects);
      else if (depth < 3) await walk(full, depth + 1);
      else problems.push(`${full}: folder outside any object`);
    }
  };
  await walk(root, 0);
  return { ok: problems.length === 0, objects, problems };
}

/**
 * What: Checks one object folder.
 * Why: Part of checkStorageRoot.
 * Security/quality: The folder must sit where the layout puts its id; each
 *   version folder holds only its inventory, sidecar and content; every
 *   content file is in the manifest with the right digest, and every
 *   manifest path exists.
 */
async function checkObject(root: string, folder: string, problems: string[], objects: string[]): Promise<void> {
  let inventory: OcflInventory;
  try {
    ({ inventory } = await readInventoryAt(folder));
  } catch (error) {
    problems.push((error as Error).message);
    return;
  }
  objects.push(inventory.id);
  if ((await objectDir(root, inventory.id)) !== folder) problems.push(`${folder}: not where the layout puts ${inventory.id}`);
  // Nothing stored may change: every version keeps every file of the one
  // before, unchanged.
  for (const p of versionChanges(inventory)) problems.push(`${inventory.id}: ${p}`);
  const declaration = await readFile(join(folder, OCFL_OBJECT_DECLARATION.name), 'utf8').catch(() => '');
  if (declaration !== OCFL_OBJECT_DECLARATION.text) problems.push(`${folder}: bad object declaration`);
  const head = versionNumber(inventory.head) ?? 0;
  const rootText = await readFile(join(folder, 'inventory.json'), 'utf8');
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
      problems.push((error as Error).message);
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
      else await walk(join(folder, name, 'content'), `${name}/content`);
    }
  }
  for (let n = 1; n <= head; n += 1) if (!(await stat(join(folder, versionName(n))).then((s) => s.isDirectory(), () => false))) problems.push(`${folder}: ${versionName(n)} missing`);
  const listed = new Set<string>();
  for (const [digest, paths] of Object.entries(inventory.manifest)) {
    for (const p of paths) {
      listed.add(p);
      const data = await readFile(join(folder, ...p.split('/'))).catch(() => undefined);
      if (data === undefined) problems.push(`${inventory.id}: ${p} missing`);
      else if ((await ocflDigest(new Uint8Array(data))) !== digest) problems.push(`${inventory.id}: ${p} changed`);
    }
  }
  for (const p of seen) if (!listed.has(p)) problems.push(`${inventory.id}: ${p} not in the manifest`);
}
