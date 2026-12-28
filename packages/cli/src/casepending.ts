/**
 * What: Reads the journal of a key holder's step that is not finished, and
 *   tells whether it has the one form this tool writes.
 * Why: The case check, the next run and the step itself must judge a
 *   journal by the same rules.
 * Security/quality: Read-only. The journal lies in a folder others may be
 *   able to write to, so nothing in it is trusted: only a fixed list of
 *   targets counts, and only files staged next to them.
 */

import { lstat, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { CASE_FILE } from '@print-to-pdf/core';
import { sealSigningTrace } from './casesign.ts';
import { CASE_RECIPIENT, linesOf, PENDING_FILE, type Pending, type SealLine, sha, SIGNING_AGE } from './caseformat.ts';

/** One file a step puts in place. */
export interface Move {
  readonly from: string;
  readonly to: string;
  readonly sha256: string;
}

/** A journal in the fixed form. */
export interface Journal {
  /** The kind of the step. */
  readonly kind: 'resealed' | 'signing-key';
  readonly baseSha256: string;
  /** The whole seal after the step. */
  readonly sealText: string;
  /** The seal lines before the step, and after it. */
  readonly before: readonly string[];
  readonly after: readonly string[];
  /** The files the new line lists. */
  readonly files: Readonly<Record<string, string>>;
  readonly moves: readonly Move[];
}

/**
 * What lies under the journal's name: nothing; something that is no plain
 * file; a file that cannot be read, or not as JSON; a journal that breaks
 * the form, with the staged files it may name; or a journal in the form.
 */
export type Lying =
  | { readonly state: 'none' }
  | { readonly state: 'not-a-file' }
  | { readonly state: 'unreadable'; readonly error: unknown }
  | { readonly state: 'not-json' }
  | { readonly state: 'bad'; readonly text: string; readonly moves: readonly Move[] }
  | { readonly state: 'good'; readonly text: string; readonly journal: Journal };

/**
 * What: Tells whether a journal move names one of the files a key
 *   holder's step replaces, staged next to it under a temporary name.
 * Why: A journal is read from a folder others can write to; it must never
 *   move or delete anything else.
 * Security/quality: Exact allow-list of targets; the staged name must be
 *   the target plus a random suffix in the same folder; no other
 *   separators, drive letters or "..".
 */
export function allowedMove(m: unknown): m is Move {
  if (typeof m !== 'object' || m === null) return false;
  const { from, to, sha256 } = m as Record<string, unknown>;
  if (typeof from !== 'string' || typeof to !== 'string' || typeof sha256 !== 'string' || !/^[0-9a-f]{64}$/u.test(sha256)) return false;
  const target = to === CASE_FILE || to === SIGNING_AGE || to === CASE_RECIPIENT || /^keys\/[A-Za-z0-9_.-]+\.json$/u.test(to);
  if (!target || to.includes('..')) return false;
  return new RegExp(`^${to.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')}\\.[0-9a-f-]{36}\\.tmp$`, 'u').test(from);
}

/**
 * What: Tells whether a path inside the case is a plain file or absent,
 *   with no link anywhere on the way.
 * Why: A link placed by someone with write access would let a rename or
 *   removal reach outside the case.
 * Security/quality: lstat on every part. A name counts as absent only if
 *   the system says so; any other answer means "no".
 */
export async function plainInside(dir: string, name: string): Promise<boolean> {
  const parts = name.split('/');
  let at = dir;
  for (const [i, part] of parts.entries()) {
    at = join(at, part);
    const last = i === parts.length - 1;
    try {
      const info = await lstat(at);
      if (last ? !info.isFile() : !info.isDirectory()) return false;
    } catch (error) {
      return last && (error as NodeJS.ErrnoException).code === 'ENOENT';
    }
  }
  return true;
}

/**
 * What: Reads what a journal says if it has the fixed form: a list of
 *   allowed targets, each named once; exactly one new line, "resealed" or
 *   "signing-key", linked to the line before; every file listed in it with
 *   the same hash; case.json only when a signing key is added, and then no
 *   sign of an earlier key in the lines before.
 * Why: Only a journal that this tool cannot have written may be thrown
 *   away without looking at the case.
 * Security/quality: Pure. Signs of a key are looked for before the new
 *   line only, as that line is such a sign itself.
 */
function journalOf(j: Partial<Pending> | null): Journal | undefined {
  if (j === null || typeof j !== 'object' || j.schema !== 'print-to-pdf/case-pending' || j.schemaVersion !== 1 || typeof j.sealText !== 'string' || typeof j.baseSha256 !== 'string') return undefined;
  if (!Array.isArray(j.moves) || !j.moves.every(allowedMove) || new Set(j.moves.map((m) => m.to)).size !== j.moves.length) return undefined;
  const after = linesOf(j.sealText);
  const before = after.slice(0, -1);
  if (before.length === 0 || j.sealText !== `${after.join('\n')}\n` || sha(`${before.join('\n')}\n`) !== j.baseSha256) return undefined;
  let last: SealLine | null;
  try {
    last = JSON.parse(after[after.length - 1] as string) as SealLine | null;
  } catch {
    return undefined;
  }
  if (last === null || typeof last !== 'object' || last.prev !== sha(before[before.length - 1] as string) || last.seq !== after.length || last.action !== 'locked') return undefined;
  const kind = last.reason;
  if ((kind !== 'resealed' && kind !== 'signing-key') || typeof last.files !== 'object' || last.files === null) return undefined;
  if (kind === 'signing-key' && sealSigningTrace(before) !== undefined) return undefined;
  const files = last.files;
  if (!j.moves.every((m) => (m.to === CASE_FILE ? kind === 'signing-key' : Object.hasOwn(files, m.to) && files[m.to] === m.sha256))) return undefined;
  return { kind, baseSha256: j.baseSha256, sealText: j.sealText, before, after, files, moves: j.moves.map(({ from, to, sha256 }) => ({ from, to, sha256 })) };
}

/**
 * What: Reads what lies under the journal's name.
 * Why: Looked at before it is opened: a pipe would make the run wait for
 *   ever, and a link could lead anywhere.
 * Security/quality: Only "no such file" means that there is no journal.
 *   Never throws. For a journal that breaks the form, the staged files are
 *   handed on only if every entry of its list is allowed.
 */
export async function readJournal(dir: string): Promise<Lying> {
  const file = join(dir, PENDING_FILE);
  let text: string;
  try {
    if (!(await lstat(file)).isFile()) return { state: 'not-a-file' };
    text = await readFile(file, 'utf8');
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ENOENT' ? { state: 'none' } : { state: 'unreadable', error };
  }
  let parsed: Partial<Pending> | null;
  try {
    parsed = JSON.parse(text) as Partial<Pending> | null;
  } catch {
    return { state: 'not-json' };
  }
  const journal = journalOf(parsed);
  if (journal !== undefined) return { state: 'good', text, journal };
  const moves: unknown = parsed === null || typeof parsed !== 'object' ? [] : parsed.moves;
  return { state: 'bad', text, moves: Array.isArray(moves) && moves.every(allowedMove) ? moves : [] };
}
