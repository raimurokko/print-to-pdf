/**
 * Finds shares of a case key that lie in a case or a capture in plain form.
 *
 * What: Looks at the content of every small file of a folder (or of files in
 *   memory) and lists the key shares among them, by case and key.
 * Why: Enough shares together open the encrypted case. Whoever passes on a
 *   folder that holds them passes on the means to open it, and storage never
 *   forgets a file once it is taken in.
 * Security/quality:
 *   - By content, never by name: a renamed share still opens the case.
 *   - Read-only. Links are not followed, only plain files are read, and
 *     nothing larger than a share could be.
 *   - The value of a share is never part of a result or a message; only a
 *     count of different ones is.
 *   - What could not be read is named, so "nothing found" is never said of a
 *     place nobody looked at.
 */

import { createHash } from 'node:crypto';
import type { Dirent } from 'node:fs';
import { readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { isBundleFolderName } from '@print-to-pdf/core';
import { NotPlainFileError, readPlainFile } from './plainfile.ts';
import { shown } from './showntext.ts';

/** Largest file looked at; a share has less than one KiB. */
export const MAX_SHARE_FILE = 64 * 1024;

/** Shares of one key: same case identifier and same hash of the key. */
export interface ShareGroup {
  readonly caseId: string;
  readonly keySha256: string;
  /** Number of different shares. */
  readonly parts: number;
  /** Shares needed to open the case (the smallest number any of them names). */
  readonly needed: number;
  readonly enough: boolean;
  readonly files: readonly string[];
}

/** What a search found. */
export interface ShareSearch {
  readonly groups: readonly ShareGroup[];
  /** Files that look like a key share but carry invalid details. */
  readonly lookalikes: readonly string[];
  /** Files and folders that could not be read. */
  readonly unsearched: readonly string[];
  /** Folder names of stored captures in which something was found. */
  readonly captures: readonly string[];
}

/** A share found in a file, or that the file only looks like one. */
type Finding = { readonly caseId: string; readonly keySha256: string; readonly k: number; readonly value: string } | 'lookalike';

/**
 * What: Tells whether the bytes of a file are a key share.
 * Why: The one place that decides it, for files on disk and in memory.
 * Security/quality: Parses untrusted text; anything that is not JSON with
 *   the exact schema name and a share value is no finding. A share whose
 *   details do not hold is still named, because its value may be good. The
 *   value itself leaves this function only as a hash.
 */
function shareIn(data: Uint8Array): Finding | undefined {
  if (data.length > MAX_SHARE_FILE) return undefined;
  const text = new TextDecoder().decode(data).trimStart();
  if (!text.startsWith('{')) return undefined;
  let s: Record<string, unknown>;
  try {
    s = JSON.parse(text) as Record<string, unknown>;
  } catch {
    return undefined;
  }
  if (s['schema'] !== 'print-to-pdf/case-key-share' || typeof s['share'] !== 'string' || s['share'] === '') return undefined;
  const caseId = s['caseId'];
  const k = s['k'];
  // Version 1 names the hash of the shared recipient, version 2 of the key.
  const key = s['schemaVersion'] === 1 ? s['sharedRecipientSha256'] : s['schemaVersion'] === 2 ? s['caseKeySha256'] : undefined;
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
  if (typeof caseId !== 'string' || !uuid.test(caseId) || typeof key !== 'string' || !/^[0-9a-f]{64}$/iu.test(key)) return 'lookalike';
  if (typeof k !== 'number' || !Number.isInteger(k) || k < 2 || k > 255) return 'lookalike';
  return { caseId: caseId.toLowerCase(), keySha256: key.toLowerCase(), k, value: createHash('sha256').update(s['share']).digest('hex') };
}

/**
 * What: The folder name of the stored capture a path belongs to, if any.
 * Why: It decides the advice: a file of its own can be taken out of the
 *   folder, one inside a stored capture must stay, or the storage is damaged.
 * Security/quality: Only a path of the storage's own form counts, and only a
 *   name a capture folder can have; anything else is a file of its own.
 */
function storedCapture(path: string): string | undefined {
  const name = /^ocfl\/(?:[^/]+\/)+v[0-9]+\/content\/([^/]+)\//u.exec(path)?.[1];
  return name !== undefined && isBundleFolderName(name) ? name : undefined;
}

/**
 * What: Sums findings up by case and key.
 * Why: Shares only open a case together with others of the same key, so the
 *   number that matters is counted per key.
 * Security/quality: The same share twice counts once (compared by the hash of
 *   its value), so copies never look like enough. If shares name different
 *   numbers as needed, the smallest counts: rather a warning too many. Names
 *   leave this function only as they may be shown.
 */
function sumUp(findings: ReadonlyArray<readonly [path: string, finding: Finding]>, unsearched: readonly string[]): ShareSearch {
  const groups = new Map<string, { caseId: string; keySha256: string; needed: number; values: Set<string>; files: string[] }>();
  const lookalikes: string[] = [];
  const captures = new Set<string>();
  for (const [path, f] of findings) {
    const capture = storedCapture(path);
    if (capture !== undefined) captures.add(shown(capture));
    if (f === 'lookalike') {
      lookalikes.push(shown(path));
      continue;
    }
    const id = `${f.caseId} ${f.keySha256}`;
    const group = groups.get(id) ?? { caseId: f.caseId, keySha256: f.keySha256, needed: f.k, values: new Set<string>(), files: [] };
    group.needed = Math.min(group.needed, f.k);
    group.values.add(f.value);
    group.files.push(shown(path));
    groups.set(id, group);
  }
  return {
    groups: [...groups.values()].map((g) => ({ caseId: g.caseId, keySha256: g.keySha256, parts: g.values.size, needed: g.needed, enough: g.values.size >= g.needed, files: g.files })),
    lookalikes,
    unsearched: unsearched.map(shown),
    captures: [...captures],
  };
}

/**
 * What: Searches a folder, hidden folders included, for key shares.
 * Why: "case check" warns about them.
 * Security/quality: See the module comment. Paths are relative, with "/". A
 *   file that is gone when its turn comes is no finding; every other failure
 *   to read is named in "unsearched".
 */
export async function findKeyShares(dir: string): Promise<ShareSearch> {
  const findings: Array<readonly [string, Finding]> = [];
  const unsearched: string[] = [];
  const failed = (rel: string, error: unknown): void => {
    const code = (error as NodeJS.ErrnoException).code;
    // Something else was put in the file's place since: that is no share.
    if (code !== 'ENOENT' && !(error instanceof NotPlainFileError)) unsearched.push(rel === '' ? '.' : rel);
  };
  const walk = async (rel: string): Promise<void> => {
    let entries: Dirent[];
    try {
      entries = await readdir(join(dir, rel), { withFileTypes: true });
    } catch (error) {
      failed(rel, error);
      return;
    }
    for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const path = rel === '' ? entry.name : `${rel}/${entry.name}`;
      if (entry.isDirectory()) await walk(path);
      else if (entry.isFile()) {
        try {
          const data = await readPlainFile(join(dir, path), MAX_SHARE_FILE);
          const found = data === undefined ? undefined : shareIn(data);
          if (found !== undefined) findings.push([path, found]);
        } catch (error) {
          failed(path, error);
        }
      }
    }
  };
  await walk('');
  return sumUp(findings, unsearched);
}

/**
 * What: The same search for files in memory (name to bytes).
 * Why: Taking a capture into a case looks at exactly the bytes that would be
 *   stored.
 * Security/quality: See shareIn.
 */
export function findKeySharesIn(files: ReadonlyMap<string, Uint8Array>): ShareSearch {
  const findings: Array<readonly [string, Finding]> = [];
  for (const [path, data] of files) {
    const found = shareIn(data);
    if (found !== undefined) findings.push([path, found]);
  }
  return sumUp(findings, []);
}

/**
 * What: Tells whether a search found nothing.
 * Why: Adding, moving, opening and checking all ask this.
 * Security/quality: Places that could not be read are no finding; whoever
 *   warns of them looks at "unsearched".
 */
export function foundNoShares(search: ShareSearch): boolean {
  return search.groups.length === 0 && search.lookalikes.length === 0;
}

/**
 * What: The files a search found something in that no stored capture holds.
 * Why: Such a file can be taken out of the folder; one inside a stored
 *   capture must stay, or the storage is damaged. The advice differs.
 * Security/quality: Names only, already fit to be shown.
 */
export function looseShareFiles(search: ShareSearch): string[] {
  return [...search.groups.flatMap((g) => g.files), ...search.lookalikes].filter((f) => storedCapture(f) === undefined);
}

/**
 * What: Every file a search found something in, for a message.
 * Why: The user must know which files to take out.
 * Security/quality: Names only, never the value of a share.
 */
export function shareFiles(search: ShareSearch): string {
  return [...search.groups.flatMap((g) => g.files), ...search.lookalikes].join(', ');
}
