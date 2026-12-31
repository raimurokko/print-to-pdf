/**
 * The private copy an unencrypted case is encrypted from.
 *
 * What: Copies a case, in either layout, into a private folder, and tells
 *   later whether the case still is what was copied.
 * Why: "case encrypt" checks a case and then locks it. If it read the case
 *   twice, someone with write access could exchange it in between, and
 *   something else than the checked state would be signed. So the case is
 *   read once; the copy is checked, and the copy is encrypted.
 * Security/quality: The target is private to the user (folders 0700, files
 *   0600) and holds plain evidence: the caller removes it, also after an
 *   error or a stop signal. Links and other special files are refused, as
 *   their content lies elsewhere and could change after the check.
 */

import { constants, lstat, mkdir, open, readdir, writeFile, type FileHandle } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { CASE_FILE } from '@print-to-pdf/core';
import { CaseError } from './case.ts';
import { CryptError } from './caseformat.ts';
import { OCFL_ROOT_ENTRIES, SYSTEM_ENTRIES } from './ocflcase.ts';
import { isOcflCase } from './casestore.ts';
import { hasKeyFile, PLAIN_SIGNING_FILE } from './plainsign.ts';

/**
 * What: Lists the files and folders of a case as relative names.
 * Why: The copy and the comparison must look at the same things.
 * Security/quality: Of a case stored in OCFL only what belongs to the case
 *   is taken (reports next to it are not); of the folder layout everything
 *   except the folders a volume makes by itself. A link or special file is
 *   refused by name, but passed over in the place of the signing key: the
 *   encrypted case never takes that key along (see keepKeyTrace).
 */
async function entriesOf(dir: string, ocfl: boolean): Promise<Map<string, 'file' | 'folder'>> {
  const out = new Map<string, 'file' | 'folder'>();
  const walk = async (rel: string): Promise<void> => {
    for (const name of (await readdir(join(dir, rel))).sort()) {
      if (rel === '' && ocfl && !OCFL_ROOT_ENTRIES.has(name)) continue;
      const path = rel === '' ? name : `${rel}/${name}`;
      const info = await lstat(join(dir, path));
      if (info.isDirectory()) {
        if (rel === '' && SYSTEM_ENTRIES.has(name)) continue;
        out.set(path, 'folder');
        await walk(path);
      } else if (info.isFile()) out.set(path, 'file');
      else if (path === KEY_FOLDER || path.startsWith(`${KEY_FOLDER}/`)) continue;
      else throw new CaseError('special-file', path);
    }
  };
  await walk('');
  return out;
}

/** Makes one new file of the private copy; tests put a failing one in its place. */
export type CreateFile = (path: string) => Promise<Pick<FileHandle, 'writeFile' | 'close'>>;
const createFile: CreateFile = (path) => open(path, 'wx', 0o600);

/** Bytes read at a time, so a file of any size fits. */
const BLOCK = 1024 * 1024;

/**
 * What: Opens a file of a case for reading, if it is a plain file.
 * Why: Its kind was looked up before; something else may have been put in
 *   its place since. So the opened file itself is asked.
 * Security/quality: A link is not followed, and a pipe does not make the
 *   run wait. Windows has neither flag; there the kind was looked up just
 *   before, which leaves a short moment for a link.
 */
async function openPlain(dir: string, rel: string): Promise<FileHandle> {
  const handle = await open(join(dir, rel), constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)).catch((error: NodeJS.ErrnoException) => {
    throw error.code === 'ELOOP' ? new CaseError('special-file', rel) : error;
  });
  if ((await handle.stat()).isFile()) return handle;
  await handle.close();
  throw new CaseError('special-file', rel);
}

/**
 * What: Reads the next block of a file; empty at its end.
 * Why: One read may give less than asked for; two files can only be
 *   compared block by block if every block but the last is full.
 * Security/quality: Never holds more than one block in memory.
 */
async function nextBlock(handle: FileHandle, buffer: Buffer): Promise<Buffer> {
  let filled = 0;
  while (filled < buffer.length) {
    const { bytesRead } = await handle.read(buffer, filled, buffer.length - filled);
    if (bytesRead === 0) break;
    filled += bytesRead;
  }
  return buffer.subarray(0, filled);
}

/**
 * What: Turns an error of the private copy into one that names the folder
 *   for temporary files.
 * Why: If that folder is full or cannot be written, the case is fine, and
 *   the user must know where space is missing.
 * Security/quality: Names the system's folder and the error code only, not
 *   the private folder in it.
 */
export function temporaryFolderError(error: unknown): CryptError {
  return new CryptError('temp-folder', `${tmpdir()} (${(error as NodeJS.ErrnoException).code ?? (error as Error).message})`);
}

/**
 * What: Tells whether an error means that a drive takes nothing more.
 * Why: Writing the case out in the exchange layout reads the private copy
 *   and writes next to it; only these errors surely mean the drive.
 * Security/quality: A short list of codes; any other error keeps its text.
 */
export function isDriveFull(error: unknown): boolean {
  return ['ENOSPC', 'EDQUOT', 'EROFS'].includes((error as NodeJS.ErrnoException).code ?? '');
}

/**
 * What: Copies a case into a new private folder and says which layout it
 *   has.
 * Why: See the module comment. The layout is decided once, from the copied
 *   case.json, so it cannot differ between two steps.
 * Security/quality: The target must not exist. Each file is copied from the
 *   opened file whose kind was checked (see openPlain). A file that vanishes
 *   while copying means the case changed ("changed-meanwhile"); an error on
 *   the side of the copy names the folder for temporary files.
 */
export async function copyCase(dir: string, target: string, create: CreateFile = createFile): Promise<{ ocfl: boolean }> {
  const writing = <T>(step: Promise<T>): Promise<T> => step.catch((error: unknown) => Promise.reject(temporaryFolderError(error)));
  await writing(mkdir(target, { mode: 0o700 }));
  const buffer = Buffer.alloc(BLOCK);
  const take = async (rel: string): Promise<void> => {
    const to = await writing(create(join(target, rel)));
    try {
      const from = await openPlain(dir, rel);
      try {
        for (let block = await nextBlock(from, buffer); block.length > 0; block = await nextBlock(from, buffer)) await writing(to.writeFile(block));
      } finally {
        await from.close();
      }
    } finally {
      await writing(to.close());
    }
  };
  try {
    await take(CASE_FILE);
    const ocfl = await isOcflCase(target);
    for (const [rel, kind] of await entriesOf(dir, ocfl)) {
      if (kind === 'folder') await writing(mkdir(join(target, rel), { mode: 0o700 }));
      else if (rel !== CASE_FILE) await take(rel);
    }
    await writing(keepKeyTrace(dir, target));
    return { ocfl };
  } catch (error) {
    if (isMissing(error)) throw new CryptError('changed-meanwhile', dir);
    throw error;
  }
}

/** Folder of the signing key in an unencrypted case. */
const KEY_FOLDER = dirname(PLAIN_SIGNING_FILE);

/**
 * What: Puts an empty key file into the copy if the case has something in its
 *   place that was not copied, such as a link.
 * Why: The copy is checked like the case itself. That something lies there is
 *   the trace of a key taken out of case.json, and must not get lost.
 * Security/quality: Reads nothing of the key. The file counts as damaged, so
 *   nobody can take it for one.
 */
async function keepKeyTrace(dir: string, target: string): Promise<void> {
  if (!hasKeyFile(dir) || hasKeyFile(target)) return;
  await mkdir(join(target, KEY_FOLDER), { recursive: true, mode: 0o700 });
  await writeFile(join(target, PLAIN_SIGNING_FILE), '', { flag: 'wx', mode: 0o600 });
}

/** Whether an error says that a file or folder is not there (any more). */
const isMissing = (error: unknown): boolean => ['ENOENT', 'ENOTDIR'].includes((error as NodeJS.ErrnoException).code ?? '');

/**
 * What: Tells whether a file has the same bytes in two folders.
 * Why: See isUnchanged.
 * Security/quality: Compares block by block, so the size does not matter;
 *   a link or special file in the place of the file is an error, not a
 *   difference.
 */
export async function sameContent(dir: string, copy: string, rel: string): Promise<boolean> {
  const a = await openPlain(dir, rel);
  try {
    const b = await openPlain(copy, rel);
    try {
      if ((await a.stat()).size !== (await b.stat()).size) return false;
      const [one, two] = [Buffer.alloc(BLOCK), Buffer.alloc(BLOCK)];
      for (;;) {
        const [x, y] = [await nextBlock(a, one), await nextBlock(b, two)];
        if (!x.equals(y)) return false;
        if (x.length === 0) return true;
      }
    } finally {
      await b.close();
    }
  } finally {
    await a.close();
  }
}

/** Files a system writes on its own while a folder is looked at; never evidence. */
const systemFile = (path: string): boolean => {
  const name = path.slice(path.lastIndexOf('/') + 1);
  return SYSTEM_ENTRIES.has(name) || name.startsWith('._');
};

/**
 * What: Tells whether a case still has exactly the files and contents of
 *   its copy.
 * Why: The copy alone makes the result right; this tells the user when the
 *   case went on meanwhile, so the encrypted case is not taken for its
 *   latest state.
 * Security/quality: Read-only, compares every byte. Something missing, new
 *   or of another kind counts as changed; so does another layout, as
 *   case.json is among the files. A file that cannot be read is an error of
 *   its own: trying again would not help.
 */
export async function isUnchanged(dir: string, copy: string, ocfl: boolean): Promise<boolean> {
  try {
    const [now, then] = [await entriesOf(dir, ocfl), await entriesOf(copy, ocfl)];
    // Only the trace of a key that lies elsewhere is in the copy.
    if (hasKeyFile(dir) && !now.has(PLAIN_SIGNING_FILE)) for (const all of [now, then]) for (const path of [KEY_FOLDER, PLAIN_SIGNING_FILE]) all.delete(path);
    const names = (all: Map<string, string>): string => JSON.stringify([...all].filter(([path]) => !systemFile(path)));
    if (names(now) !== names(then)) return false;
    for (const [path, kind] of then) {
      if (kind === 'file' && !systemFile(path) && !(await sameContent(dir, copy, path))) return false;
    }
    return true;
  } catch (error) {
    if (isMissing(error) || (error instanceof CaseError && error.reason === 'special-file')) return false;
    throw error;
  }
}
