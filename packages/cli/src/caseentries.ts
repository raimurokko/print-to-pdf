/**
 * Finds links and special files in the place of a case's own files.
 *
 * What: Lists every entry below the folder of an unencrypted case that has to
 *   be a real file or a real folder but is something else: a link, a pipe, a
 *   device, or a folder in the place of a file.
 * Why: Reading follows a link. Evidence behind one lies outside the case: the
 *   check would pass as long as the other place keeps it, a copy of the case
 *   would lack it, and whoever owns that place could change it unseen.
 * Security/quality:
 *   - Entries are only listed here, never opened, so nothing can make this
 *     wait. Whoever reads a file later still asks for its kind again (see
 *     plainfile.ts), as it could be exchanged in between.
 *   - At the top of a case only names this tool expects count; other things
 *     the user keeps there are not its business. Inside the case's own folders
 *     a link or a special file counts under any name.
 *   - Many drives take "Signatures" for "signatures". So each expected name
 *     that is not in the list of the folder is also asked for by itself, as
 *     every reader and writer does.
 *   - The case folder itself, and all above it, may be links. A case may lie
 *     on another drive.
 *   - The folder with the signing key is left out: the evidence does not
 *     depend on it, and it has a notice of its own (see plainsign.ts).
 */

import type { Dirent } from 'node:fs';
import { lstat, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { BUNDLE_SUFFIX, CASE_FILE, CASE_LOG_FILE, CASE_STAMP_FOLDER, custodyFileName, custodyStampFolder, isBundleFolderName, MANIFEST_NAME, OCFL_OBJECT_DECLARATION, OCFL_ROOT_DECLARATION, SELECTORS_FILE } from '@print-to-pdf/core';
import { CaseError } from './caseformat.ts';
import { SIGNATURES } from './casesign.ts';
import { CASE_README, OCFL_LAYOUT } from './casestore.ts';
import { CASE_SIGNATURE_FOLDER } from './device.ts';
import { OCFL_FOLDER, STAGING_FOLDER } from './ocfl.ts';
import { readPlainFile } from './plainfile.ts';

type Kind = 'file' | 'folder';

/** What follows the name of a capture in the name of its private record. */
const PRIVATE_RECORD_ENDING = '_private.json';

/** Files with a fixed name in the storage; a folder of that name is no such file. */
const STORAGE_FILES: ReadonlySet<string> = new Set(['inventory.json', 'inventory.json.sha256', OCFL_OBJECT_DECLARATION.name, OCFL_ROOT_DECLARATION.name, 'ocfl_layout.json', 'config.json']);

/**
 * What: The kind an entry at the top of a case must have; nothing if this
 *   tool does not expect it there.
 * Why: The two layouts of an unencrypted case keep different things there.
 * Security/quality: Pure; fixed names, and names built from the name of a
 *   capture folder.
 */
function kindAtTop(name: string, ocfl: boolean): Kind | undefined {
  if (name === CASE_FILE || name === CASE_README || name === SELECTORS_FILE) return 'file';
  if (ocfl) return name === OCFL_FOLDER || name === STAGING_FOLDER ? 'folder' : undefined;
  if (name === CASE_LOG_FILE) return 'file';
  if (name === CASE_STAMP_FOLDER || name === CASE_SIGNATURE_FOLDER || name === SIGNATURES) return 'folder';
  const [chain, stamps, record] = [custodyFileName(''), custodyStampFolder(''), PRIVATE_RECORD_ENDING];
  const belongsTo = (ending: string): boolean => name.endsWith(ending) && isBundleFolderName(name.slice(0, -ending.length));
  if (belongsTo(chain) || belongsTo(record)) return 'file';
  return belongsTo(stamps) || isBundleFolderName(name) ? 'folder' : undefined;
}

/**
 * What: The names this tool may ask for at the top of a case that are not in
 *   the list of its entries: the fixed ones, and those built from the name of
 *   each capture found there.
 * Why: On a drive that does not tell upper from lower case, such a name leads
 *   to an entry written another way, which the list does not show as expected.
 * Security/quality: Pure. Names are not compared without their case, because
 *   on other drives "Ocfl" is the user's own entry. Only the ending of a
 *   capture is looked for in any case, to find what to ask for.
 */
function namesNotListed(listed: readonly string[], ocfl: boolean): string[] {
  const fixed = [CASE_README, SELECTORS_FILE, ...(ocfl ? [OCFL_FOLDER, STAGING_FOLDER] : [CASE_LOG_FILE, CASE_STAMP_FOLDER, CASE_SIGNATURE_FOLDER, SIGNATURES])];
  const captures = ocfl
    ? []
    : listed.flatMap((name) => {
        const stem = /^(.+)__ptp(?:_custody\.jsonl|_custody|_private\.json)?$/iu.exec(name)?.[1];
        const folder = `${stem ?? ''}${BUNDLE_SUFFIX}`;
        return stem !== undefined && isBundleFolderName(folder) ? [folder, custodyFileName(folder), custodyStampFolder(folder), `${folder}${PRIVATE_RECORD_ENDING}`] : [];
      });
  return [...new Set([...fixed, ...captures])].filter((name) => !listed.includes(name));
}

/**
 * What: The kind an entry further down must have; nothing if either may be.
 * Why: Something of the wrong kind in the place of a known file must be named
 *   as that, not as a missing file.
 * Security/quality: Pure. "parts" is the path below the case folder. What a
 *   version of the storage holds is not judged here; the storage check
 *   compares it with the inventory.
 */
function kindBelow(parts: readonly string[], ocfl: boolean): Kind | undefined {
  const name = parts[parts.length - 1] as string;
  if (ocfl) {
    if (parts[0] !== OCFL_FOLDER || parts.slice(0, -1).includes('content')) return undefined;
    if (STORAGE_FILES.has(name)) return 'file';
    return /^v[1-9][0-9]*$/u.test(name) || name === 'content' ? 'folder' : undefined;
  }
  if (parts.length > 2) return undefined;
  if (isBundleFolderName(parts[0] as string)) return name === MANIFEST_NAME ? 'file' : undefined;
  return /^[1-9][0-9.a-z]*\.(json|tsr|dsig)$|^device-[0-9a-f-]+\.json$/u.test(name) ? 'file' : undefined;
}

/**
 * What: Tells whether an entry is not of the kind it must have.
 * Why: One rule for the top of a case and for all below it.
 * Security/quality: Without a fixed kind only a real file or folder is right.
 */
function isWrong(entry: Pick<Dirent, 'isFile' | 'isDirectory'>, kind: Kind | undefined): boolean {
  return kind === 'file' ? !entry.isFile() : kind === 'folder' ? !entry.isDirectory() : !entry.isFile() && !entry.isDirectory();
}

/**
 * What: The full paths of all entries of a case that should be real files or
 *   folders and are not, in a fixed order; none for a folder that is no case.
 * Why: See the module comment. The check reports them all.
 * Security/quality: Nothing is opened but case.json, and only if that is an
 *   ordinary file; if it is not, nothing else can be judged and it is named
 *   alone. Of an encrypted case only case.json is looked at; a case that also
 *   names the unencrypted storage is read as that, so it is looked at, too. A
 *   folder that cannot be listed is passed over: the readers name it with its
 *   reason.
 */
export async function notRealEntries(dir: string): Promise<string[]> {
  const file = join(dir, CASE_FILE);
  const info = await lstat(file).catch(() => undefined);
  if (info === undefined) return [];
  if (!info.isFile()) return [file];
  let value: { layout?: unknown; encrypted?: unknown } | null;
  try {
    value = JSON.parse(Buffer.from(await readPlainFile(file)).toString('utf8')) as typeof value;
  } catch {
    return [];
  }
  if (typeof value !== 'object' || value === null) return [];
  const ocfl = value.layout === OCFL_LAYOUT;
  if (value.encrypted !== undefined && !ocfl) return [];
  const found: string[] = [];
  const judge = async (path: readonly string[], entry: Pick<Dirent, 'isFile' | 'isDirectory'>, kind: Kind | undefined): Promise<void> => {
    if (isWrong(entry, kind)) found.push(join(dir, ...path));
    // Working files of a step may come and go at any time.
    else if (entry.isDirectory() && path[0] !== STAGING_FOLDER) await walk(path);
  };
  const walk = async (parts: readonly string[]): Promise<void> => {
    const entries = await readdir(join(dir, ...parts), { withFileTypes: true }).catch((): Dirent[] => []);
    for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const path = [...parts, entry.name];
      const kind = parts.length === 0 ? kindAtTop(entry.name, ocfl) : kindBelow(path, ocfl);
      if (parts.length === 0 && kind === undefined) continue;
      // Hidden files in a capture folder are never read as part of it.
      if (!ocfl && parts.length > 0 && entry.name.startsWith('.')) continue;
      await judge(path, entry, kind);
    }
    if (parts.length > 0) return;
    for (const name of namesNotListed(entries.map((entry) => entry.name), ocfl)) {
      const entry = await lstat(join(dir, name)).catch(() => undefined);
      if (entry !== undefined) await judge([name], entry, kindAtTop(name, ocfl));
    }
  };
  await walk([]);
  return found;
}

/**
 * What: Refuses a case in which an entry is not a real file or folder.
 * Why: Asked before anything is read for a step or written: a new line would
 *   otherwise be added to a case that lies partly elsewhere, or be written
 *   to that other place.
 * Security/quality: Read-only; names every such entry.
 */
export async function refuseNotReal(dir: string): Promise<void> {
  const found = await notRealEntries(dir);
  if (found.length > 0) throw new CaseError('not-real', found.join(', '));
}

/**
 * What: Tells whether a path lies in, on or above one of the entries found.
 * Why: What is stored there was not looked at completely, so nobody can say
 *   whether it is missing or changed.
 * Security/quality: Pure; compares whole names of folders, not beginnings.
 */
export function touches(found: readonly string[], path: string): boolean {
  return lies(found, path) || found.some((f) => f.startsWith(join(path, '/')));
}

/**
 * What: Tells whether a path is one of the entries found or lies in one.
 * Why: Then nothing of it can be read as part of the case.
 * Security/quality: Pure; compares whole names of folders, not beginnings.
 */
export function lies(found: readonly string[], path: string): boolean {
  return found.some((f) => f === path || path.startsWith(join(f, '/')));
}
