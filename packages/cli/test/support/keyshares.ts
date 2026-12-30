/**
 * What: Invented key shares, the search for them as the tests call it, a
 *   small capture, a listing of a folder with hashes and a command runner.
 * Why: The tests of the search and of the commands that use it need the same
 *   few steps. The tool itself is loaded only when a step needs it, so a test
 *   file can put its libraries in place first (see testlibs.ts).
 * Security/quality: The shares are random bytes and open nothing. Every
 *   share value made here is remembered, so each result and each message can
 *   be searched for it. Only folders for temporary files are used, and no
 *   network.
 */
import './ownhome.ts';
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { lstat, mkdir, readdir, readFile, readlink } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';

/** Shares of one key, as the search reports them. */
export interface ShareGroup {
  readonly caseId: string;
  readonly keySha256: string;
  readonly parts: number;
  readonly needed: number;
  readonly enough: boolean;
  readonly files: readonly string[];
}

/** What the search reports. */
export interface ShareSearch {
  readonly groups: readonly ShareGroup[];
  readonly lookalikes: readonly string[];
  readonly unsearched: readonly string[];
  readonly captures: readonly string[];
}

/** The functions of the search. */
interface SearchModule {
  findKeyShares(dir: string): Promise<ShareSearch>;
  findKeySharesIn(files: ReadonlyMap<string, Uint8Array>): ShareSearch;
  foundNoShares(search: ShareSearch): boolean;
}

/** Every share value made in this process. */
const VALUES = new Set<string>();

/**
 * What: Loads the search.
 * Why: Loaded by each test and not at the top of a file, so a missing
 *   function fails the test that needs it and leaves the others alone.
 * Security/quality: A fixed path below the sources of the tool.
 */
async function searchModule(): Promise<SearchModule> {
  return (await import(new URL('../../src/sharesearch.ts', import.meta.url).href)) as SearchModule;
}

/**
 * What: Fails if any share value made here, or read with rememberShare, is
 *   in a result or a text.
 * Why: Whoever sees a report or a message must not get a share with it.
 * Security/quality: Looks at the whole value as JSON, and at the message and
 *   stack of an error, which JSON leaves out.
 */
export function assertNoShareValue(value: unknown): void {
  const text = value instanceof Error ? `${value.message}\n${value.stack ?? ''}\n${JSON.stringify(value)}` : typeof value === 'string' ? value : (JSON.stringify(value) ?? '');
  // The value itself stays out of the message of the failing test.
  for (const share of VALUES) assert.equal(text.includes(share), false, 'the value of a share is in the output');
}

/**
 * What: Remembers the value of a share the tool made.
 * Why: Real shares must stay out of every output as well as invented ones.
 * Security/quality: Kept in memory only.
 */
export function rememberShare(text: string): string {
  const { share } = JSON.parse(text) as { share: string };
  assert.ok(share.length > 20);
  VALUES.add(share);
  return text;
}

/**
 * What: Searches a folder and gives the lists in a fixed order.
 * Why: The order of the entries is not part of what the search promises.
 * Security/quality: Every result is searched for share values.
 */
export async function search(dir: string): Promise<ShareSearch> {
  return ordered(await (await searchModule()).findKeyShares(dir));
}

/** Searches files in memory; otherwise as search. */
export async function searchIn(files: ReadonlyMap<string, Uint8Array>): Promise<ShareSearch> {
  return ordered((await searchModule()).findKeySharesIn(files));
}

/** Whether the search calls a result "nothing found". */
export async function foundNone(result: ShareSearch): Promise<boolean> {
  return (await searchModule()).foundNoShares(result);
}

/**
 * What: Sorts every list of a result.
 * Why: See search.
 * Security/quality: Also the one place where each result is searched for
 *   share values, so no test can forget it.
 */
export function ordered(result: ShareSearch): ShareSearch {
  assertNoShareValue(result);
  const key = (g: ShareGroup): string => `${g.caseId} ${g.keySha256}`;
  return {
    groups: result.groups.map((g) => ({ ...g, files: [...g.files].sort() })).sort((a, b) => (key(a) < key(b) ? -1 : 1)),
    lookalikes: [...result.lookalikes].sort(),
    unsearched: [...result.unsearched].sort(),
    captures: [...result.captures].sort(),
  };
}

/** A result with nothing in it. */
export const NOTHING: ShareSearch = { groups: [], lookalikes: [], unsearched: [], captures: [] };

/** A made-up SHA-256. */
export const someHash = (): string => randomBytes(32).toString('hex');

/** A new share value, remembered. */
export function shareValue(): string {
  const value = randomBytes(33).toString('base64');
  VALUES.add(value);
  return value;
}

/**
 * What: The fields of an invented share in version 2 or 1, with changes.
 * Why: Each test changes the one field it is about.
 * Security/quality: The names of the fields are written out here instead of
 *   being taken from the tool, so a change of the format shows.
 */
export function share(changes: Readonly<Record<string, unknown>> = {}, version: 1 | 2 = 2): Record<string, unknown> {
  return {
    schema: 'print-to-pdf/case-key-share',
    schemaVersion: version,
    caseId: randomUUID(),
    variant: 'A',
    k: 2,
    n: 3,
    index: 1,
    [version === 1 ? 'sharedRecipientSha256' : 'caseKeySha256']: someHash(),
    share: shareValue(),
    ...changes,
  };
}

/** The text of a share file, as the tool writes it. */
export const textOf = (value: unknown): string => `${JSON.stringify(value)}\n`;

/**
 * What: Saves a small capture with the tool's own writer.
 * Why: Only a capture that passes the full check gets as far as the search.
 * Security/quality: Fixed invented content; no page is loaded.
 */
export async function saveCapture(out: string, n = 1): Promise<string> {
  await mkdir(out, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 16, 9, 0, n));
  const url = `https://example.com/${n}`;
  const pdf = Uint8Array.of(1, 2, n);
  const c: Capture = {
    pdf, sha256: '', suggestedName: `p${n}.pdf`, baseName: `Page${n}`, url, finalUrl: url,
    title: `Page ${n}`, retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: pdf, notes: [],
    docInfo: buildPdfDocumentInfo({ url, title: `Page ${n}`, retrievedAt: date, offsetMinutes: 60 }),
  };
  const { saveBundle } = await import('../../src/writer.ts');
  return (await saveBundle(out, c, { pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } })).folder;
}

/**
 * What: Lists everything below a folder: folders, links with their target,
 *   and files with their hash. "not there" for a folder that does not exist.
 * Why: "Nothing was written" is only shown by comparing everything.
 * Security/quality: Hidden entries count; links are not followed.
 */
export async function treeOf(dir: string): Promise<readonly string[] | 'not there'> {
  if ((await lstat(dir).catch(() => undefined)) === undefined) return 'not there';
  const out: string[] = [];
  for (const e of await readdir(dir, { withFileTypes: true, recursive: true })) {
    const full = join(e.parentPath, e.name);
    const what = e.isSymbolicLink() ? `link ${await readlink(full)}` : e.isFile() ? createHash('sha256').update(await readFile(full)).digest('hex') : e.isDirectory() ? 'folder' : 'other';
    out.push(`${relative(dir, full).split(sep).join('/')} ${what}`);
  }
  return out.sort();
}

/**
 * What: Runs the command line without network and returns its code and text.
 * Why: Users meet the commands, not the functions behind them.
 * Security/quality: The settings folder is the one of this test process (see
 *   ownhome.ts); the text is searched for share values.
 */
export async function cli(args: readonly string[], env: Readonly<Record<string, string>> = {}): Promise<{ code: number; text: string }> {
  const lines: string[] = [];
  const say = (t: string): void => void lines.push(t);
  const { run } = await import('../../src/run.ts');
  const code = await run([...args, '--lang', 'en', '--no-timestamp', '--no-trusted-list', '--no-device'], { ...process.env, ...env }, { out: say, err: say });
  const text = lines.join('\n');
  assertNoShareValue(text);
  return { code, text };
}
