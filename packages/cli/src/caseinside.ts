/**
 * What: Tells whether a folder is, or lies in, another folder, by where they
 *   really are on the disk, also when one or both are not there yet.
 * Why: Key shares in plain form must never lie in a case: whoever passes the
 *   case on would pass on the means to open it.
 * Security/quality:
 *   - Folders that are there are compared by the file system's own identity
 *     (device and file number), so a link, another spelling (upper and lower
 *     case, Unicode forms, short names on Windows) or a mounted second path
 *     does not hide it.
 *   - Of a folder that is not there yet, the part that is there is compared
 *     that way and only the rest by name.
 *   - Synchronous, so it can run right before a synchronous write. It only
 *     reads. An error other than "not there" is thrown, and so is a place
 *     that is there but whose real path the system does not tell (such as
 *     "/.vol/..." on a Mac): neither is taken for a safe one.
 */

import { type BigIntStats, lstatSync, readlinkSync, realpathSync, statSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';

/** Longest chain of links to folders that are not there yet; more is a loop. */
const MAX_LINKS = 40;

/** Runs a reading step; nothing if there is no such entry, any other error is thrown. */
function ifThere<T>(step: () => T): T | undefined {
  try {
    return step();
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw error;
  }
}

/**
 * What: Splits a path into the nearest folder above it (or itself) that is
 *   there, by its real path, and the names below it that are missing.
 * Why: Both folders may still have to be made.
 * Security/quality: A link that leads to something not there yet is followed
 *   by hand, from the real folder it lies in: once its target is made, the
 *   path leads there. An entry that is there but has no real path is an
 *   error, not a missing one. Exported so a folder can be asked on its own.
 */
export function placeOf(path: string): { readonly there: string; readonly missing: readonly string[] } {
  let at = resolve(path);
  const missing: string[] = [];
  for (let links = 0; ; ) {
    const real = ifThere(() => realpathSync.native(at));
    if (real !== undefined) return { there: real, missing };
    const entry = ifThere(() => lstatSync(at));
    if (entry !== undefined && !entry.isSymbolicLink()) throw Object.assign(new Error(`EINVAL: no real path, ${path}`), { code: 'EINVAL', path });
    if (entry !== undefined) {
      links += 1;
      if (links > MAX_LINKS) throw Object.assign(new Error(`ELOOP: too many links, ${path}`), { code: 'ELOOP', path });
      at = resolve(realpathSync.native(dirname(at)), readlinkSync(at));
      continue;
    }
    if (dirname(at) === at) return { there: at, missing };
    missing.unshift(basename(at));
    at = dirname(at);
  }
}

/** Whether two entries are the same one; a file system without file numbers never says so. */
function sameEntry(a: BigIntStats, b: BigIntStats): boolean {
  return a.ino !== 0n && a.ino === b.ino && a.dev === b.dev;
}

/**
 * What: Tells whether the file system at a folder treats upper and lower case
 *   as the same name.
 * Why: Two folders that are both still missing can only be compared by name,
 *   and "Case" and "case" are one folder on most Macs and on Windows, but two
 *   on Linux.
 * Security/quality: Asks for the folder (or the next one above with a letter
 *   in its name) in the other case and compares identities. Only the same
 *   file system can answer: the name of a mounted drive is kept by the one
 *   it is mounted in. Without an answer the names count as the same, the
 *   stricter way.
 */
function foldsCase(folder: string): boolean {
  for (let at = folder; dirname(at) !== at; at = dirname(at)) {
    const here = statSync(at, { bigint: true });
    if (statSync(dirname(at), { bigint: true }).dev !== here.dev) return true;
    const name = basename(at);
    const other = name === name.toUpperCase() ? name.toLowerCase() : name.toUpperCase();
    if (other === name) continue;
    const swapped = ifThere(() => statSync(join(dirname(at), other), { bigint: true }));
    return swapped !== undefined && sameEntry(swapped, here);
  }
  return true;
}

/**
 * What: One spelling for all names a file system without upper and lower case
 *   takes for the same.
 * Why: Lower case alone is not enough: "Straße" and "STRASSE", or the two
 *   forms of a Greek sigma, are one name there.
 * Security/quality: Lower case first, then upper case, because some letters
 *   have a partner in one direction only. Treating two names as the same that
 *   are not would only refuse a folder too many.
 */
function foldedName(name: string | undefined): string | undefined {
  return name?.normalize('NFD').toLowerCase().toUpperCase().normalize('NFD');
}

/**
 * What: Tells whether "path" is "folder" or lies anywhere in it.
 * Why: See the module comment.
 * Security/quality: The other way round (the folder lies in the path) is no
 *   finding: a case may well lie beside its shares. Names are compared whole,
 *   so "case-shares" does not lie in "case".
 */
export function liesIn(path: string, folder: string): boolean {
  const inner = placeOf(path);
  const outer = placeOf(folder);
  const target = statSync(outer.there, { bigint: true });
  if (outer.missing.length === 0) {
    for (let at = inner.there; ; at = dirname(at)) {
      if (at === outer.there || sameEntry(statSync(at, { bigint: true }), target)) return true;
      if (dirname(at) === at) return false;
    }
  }
  // The folder is not there yet: only a path that is missing from the same
  // place on can lie in it.
  if (inner.there !== outer.there && !sameEntry(statSync(inner.there, { bigint: true }), target)) return false;
  const fold = foldsCase(outer.there);
  const plain = (name: string | undefined): string | undefined => (fold ? foldedName(name) : name?.normalize('NFD'));
  return outer.missing.every((name, i) => plain(name) === plain(inner.missing[i]));
}
