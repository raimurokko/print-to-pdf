/**
 * What: Checks saved capture folders again: every file against the
 *   manifest's checksums, the time-stamp against the manifest, and, if a
 *   validator is available, each PDF against the PDF/A level it claims.
 * Why: Evidence is often checked long after it was saved, by someone else,
 *   or after it was copied between systems. Captures from the browser
 *   extension can only get their PDF/A check this way.
 * Security/quality: Read-only: nothing in the folders is written or
 *   changed. Only names listed in the manifest are opened, and only plain
 *   file names (no folders, no "..") are accepted, so a tampered manifest
 *   cannot make the check read files elsewhere.
 */
import { createHash } from 'node:crypto';
import { readdir, readFile, stat } from 'node:fs/promises';
import { basename, join } from 'node:path';
import { isBundleFolderName, MANIFEST_NAME, MANIFEST_SCHEMA, TIMESTAMP_NAME } from '@print-to-pdf/core';
import { verifyTimeStamp } from './timestamp.ts';
import type { Validator } from './validate.ts';
import { readZip } from './zip.ts';

/** Ending of a capture packed as ZIP (see --bundle zip). */
export const BUNDLE_ZIP_ENDING = '.zip';

/** Read access to the files of one capture, in a folder or in a ZIP. */
export interface CaptureSource {
  readonly id: string;
  readonly names: readonly string[];
  read(name: string): Promise<Uint8Array | undefined>;
}

/**
 * What: Opens a capture folder or a capture ZIP for reading.
 * Why: Checks and the index work the same on both forms.
 * Security/quality: ZIPs are read fully into memory with the strict reader;
 *   only entries inside the capture's own folder are used. Folder reads
 *   take plain names only.
 */
export async function openCapture(path: string): Promise<CaptureSource> {
  const name = basename(path);
  if (name.endsWith(BUNDLE_ZIP_ENDING)) {
    const id = name.slice(0, -BUNDLE_ZIP_ENDING.length);
    const entries = readZip(new Uint8Array(await readFile(path)));
    const files = new Map<string, Uint8Array>();
    for (const [entry, data] of entries) if (entry.startsWith(`${id}/`) && !entry.slice(id.length + 1).includes('/')) files.set(entry.slice(id.length + 1), data);
    return { id, names: [...files.keys()].sort(), read: (file) => Promise.resolve(files.get(file)) };
  }
  return {
    id: name,
    names: (await readdir(path)).filter((file) => !file.startsWith('.')).sort(),
    read: async (file) => {
      if (/[/\\]/u.test(file) || file === '.' || file === '..') return undefined;
      try {
        return new Uint8Array(await readFile(join(path, file)));
      } catch {
        return undefined;
      }
    },
  };
}

/** Result of checking one capture folder. */
export interface FolderCheck {
  readonly folder: string;
  readonly id: string;
  /** True if every listed file is present and unchanged and the time-stamp, if any, is valid. */
  readonly ok: boolean;
  readonly checkedFiles: number;
  readonly missing: readonly string[];
  readonly changed: readonly string[];
  /** Files in the folder that the manifest does not list. */
  readonly unlisted: readonly string[];
  readonly timestamp: { readonly status: 'valid' | 'invalid' | 'none'; readonly genTime?: Date; readonly problem?: string };
  readonly pdfa: ReadonlyArray<{ readonly path: string; readonly target: string; readonly result: 'pass' | 'fail' }>;
  /** Set if the manifest itself could not be read. */
  readonly problem?: string;
}

/** Manifest entries as read from disk (untrusted). */
interface ManifestFile {
  path?: unknown;
  sha256?: unknown;
  sizeBytes?: unknown;
  pdfa?: { target?: unknown };
}

/**
 * What: Finds the capture folders and capture ZIPs to check.
 * Why: The user may point at one capture or at a folder full of them.
 * Security/quality: Only folder names in the capture pattern are taken
 *   from a parent folder; sorted for a stable report.
 */
export async function captureFolders(path: string): Promise<string[]> {
  const name = basename(path);
  if (isBundleFolderName(name) || (name.endsWith(BUNDLE_ZIP_ENDING) && isBundleFolderName(name.slice(0, -BUNDLE_ZIP_ENDING.length)))) {
    await stat(path);
    return [path];
  }
  const entries = await readdir(path, { withFileTypes: true });
  return entries
    .filter((entry) =>
      (entry.isDirectory() && isBundleFolderName(entry.name)) ||
      (entry.isFile() && entry.name.endsWith(BUNDLE_ZIP_ENDING) && isBundleFolderName(entry.name.slice(0, -BUNDLE_ZIP_ENDING.length))))
    .map((entry) => join(path, entry.name))
    .sort();
}

/**
 * What: Checks one capture folder.
 * Why: See module comment.
 * Security/quality: Every problem is reported, none stops the check.
 */
export async function checkFolder(folder: string, validator?: Validator): Promise<FolderCheck> {
  let source: CaptureSource;
  try {
    source = await openCapture(folder);
  } catch (error) {
    const id = basename(folder);
    return { folder, id, ok: false, checkedFiles: 0, missing: [], changed: [], unlisted: [], pdfa: [], timestamp: { status: 'none' }, problem: (error as Error).message };
  }
  const id = source.id;
  const empty = { folder, id, checkedFiles: 0, missing: [], changed: [], unlisted: [], pdfa: [] };
  let manifestBytes: Uint8Array;
  let files: ManifestFile[];
  try {
    const read = await source.read(MANIFEST_NAME);
    if (read === undefined) throw new Error('missing');
    manifestBytes = read;
    const manifest = JSON.parse(new TextDecoder().decode(manifestBytes)) as { schema?: unknown; files?: unknown };
    if (manifest.schema !== MANIFEST_SCHEMA || !Array.isArray(manifest.files)) throw new Error('not a manifest of this tool');
    files = manifest.files as ManifestFile[];
  } catch (error) {
    return { ...empty, ok: false, timestamp: { status: 'none' }, problem: `manifest.json: ${(error as Error).message}` };
  }
  const missing: string[] = [];
  const changed: string[] = [];
  const pdfa: Array<{ path: string; target: string; result: 'pass' | 'fail' }> = [];
  const listed = new Set<string>([MANIFEST_NAME, TIMESTAMP_NAME]);
  for (const file of files) {
    const name = typeof file.path === 'string' ? file.path : '';
    if (name === '' || /[/\\]/u.test(name) || name === '.' || name === '..') {
      changed.push(String(file.path));
      continue;
    }
    listed.add(name);
    const data = await source.read(name);
    if (data === undefined) {
      missing.push(name);
      continue;
    }
    const hash = createHash('sha256').update(data).digest('hex');
    if (hash !== file.sha256 || data.length !== file.sizeBytes) {
      changed.push(name);
      continue;
    }
    const target = file.pdfa?.target;
    if (validator !== undefined && validator.kind !== 'none' && typeof target === 'string' && /^[23][abu]$/u.test(target)) {
      pdfa.push({ path: name, target, result: (await validator.check(data, target)) ? 'pass' : 'fail' });
    }
  }
  const unlisted = source.names.filter((name) => !listed.has(name)).sort();
  let timestamp: FolderCheck['timestamp'] = { status: 'none' };
  // No time-stamp file is allowed (extension captures, --no-timestamp).
  const tsr = await source.read(TIMESTAMP_NAME);
  if (tsr !== undefined) {
    try {
      const { token } = await verifyTimeStamp(tsr, createHash('sha256').update(manifestBytes).digest());
      timestamp = { status: 'valid', genTime: token.genTime };
    } catch (error) {
      timestamp = { status: 'invalid', problem: (error as Error).message };
    }
  }
  const ok = missing.length === 0 && changed.length === 0 && timestamp.status !== 'invalid' && pdfa.every((p) => p.result === 'pass');
  return { folder, id, ok, checkedFiles: files.length - missing.length - changed.length, missing, changed, unlisted, timestamp, pdfa };
}
