/**
 * What: Full-text search over saved captures: reads title, addresses, article
 *   text, identifiers and page facts from the capture folders of a case or
 *   of an output folder, builds a search index in memory and answers
 *   queries with marked hits; also finds which captures match the case's
 *   selectors.
 * Why: A case with dozens of captures must be searchable by word, name or
 *   indicator. The capture folders stay the only source of truth: the index
 *   is rebuilt from them on every run and never written anywhere.
 * Security/quality:
 *   - No file is written: the index lives in memory only and is closed at
 *     the end, so searching leaves no trace outside the case (not even a
 *     cache), whatever the protection level.
 *   - Only files the manifest lists, with the hash the manifest names, are
 *     read; a changed or unreadable capture is reported and left out, never
 *     indexed with wrong content.
 *   - In a case, only captures the case log lists are searched; folders the
 *     log does not know are reported, not searched.
 *   - Encrypted cases are refused: they are searched after "case open", in
 *     the plain copy, so this module never handles keys.
 *   - Page text is untrusted: user input reaches the search engine only as
 *     quoted phrases (see core/selectors.ts); hit markers use characters
 *     removed from the text beforehand, so a page cannot fake a marker.
 */
import { createHash } from 'node:crypto';
import { stat } from 'node:fs/promises';
import { basename, join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import {
  CASE_FILE,
  ftsQuery,
  MANIFEST_NAME,
  MARK_END,
  MARK_START,
  parseSearchQuery,
  parseSelectorsFile,
  selectorQuery,
  SELECTORS_FILE,
  stripSectionIds,
  type EvidenceRecord,
  type Selector,
} from '@print-to-pdf/core';
import { readAnyCase, type AnyCaseState } from './caseops.ts';
import { hasEncryptedFiles, isEncryptedCase } from './casecrypt.ts';
import { notRealEntries, touches } from './caseentries.ts';
import { captureFolders, openCapture } from './check.ts';
import { readPlainText } from './plainfile.ts';
import type { AnchorSource } from './timestamp.ts';
import { savedStampTime } from './writer.ts';

/** Most characters of article text indexed per capture. */
const MAX_BODY = 2_000_000;
/** Default and largest number of search results. */
export const DEFAULT_LIMIT = 50;
export const MAX_LIMIT = 1000;

/** Why loading or searching failed. */
export class SearchError extends Error {
  readonly reason: 'encrypted' | 'not-found' | 'no-fts' | 'broken-case' | 'bad-selectors' | 'not-real';
  constructor(reason: SearchError['reason'], message: string) {
    super(message);
    this.name = 'SearchError';
    this.reason = reason;
  }
}

/** One capture as read for searching and for the case report. */
export interface CollectedCapture {
  /** Full path of the folder or ZIP. */
  readonly path: string;
  /** Folder name. */
  readonly id: string;
  readonly captureId?: string;
  readonly title: string;
  readonly url: string;
  readonly retrievedAt: string;
  readonly tlp: string;
  /** SHA-256 of manifest.json (what the case log and a time-stamp cover). */
  readonly manifestSha256: string;
  /** Checked time-stamp over the manifest, if asked for and present. */
  readonly timestamp?: { readonly genTime: Date; readonly qualified?: string };
  readonly record: EvidenceRecord;
  /** Article text without front matter, if the capture has one. */
  readonly body: string;
  /** Identifiers in plain (refanged) form. */
  readonly identifiers: readonly string[];
}

/** A capture that could not be used, with the reason. */
export interface SkippedCapture {
  readonly id: string;
  readonly reason: 'no-manifest' | 'changed' | 'unreadable' | 'not-in-case' | 'missing';
}

/** Captures of one case or folder. */
export interface Collection {
  readonly kind: 'case' | 'folder';
  readonly roots: readonly string[];
  readonly caseId?: string;
  readonly caseTitle?: string;
  readonly captures: readonly CollectedCapture[];
  readonly skipped: readonly SkippedCapture[];
  /** Selectors of the case (empty without a case or a selectors file). */
  readonly selectors: readonly Selector[];
}

/** Removes the hit-marker characters, so page text can never contain one. */
function unmark(text: string): string {
  return text.replace(/[\uE000\uE001]/gu, '');
}

/**
 * What: Removes the Markdown front matter (between the first two "---"
 *   lines) of an article file.
 * Why: The front matter repeats title and address, which are indexed in
 *   their own fields, and would distort ranking.
 * Security/quality: Only a block at the very start is removed. Section
 *   marker lines are removed afterwards (stripSectionIds), so neither is
 *   indexed or shown in snippets.
 */
function stripFrontMatter(md: string): string {
  if (!md.startsWith('---\n')) return md;
  const end = md.indexOf('\n---', 4);
  return end < 0 ? md : md.slice(md.indexOf('\n', end + 4) + 1);
}

/** Undoes defanging for the index (domains and IPs are stored defanged). */
function refang(value: string): string {
  return value.replace(/\[\.\]/gu, '.').replace(/\[:\]/gu, ':');
}

/**
 * What: Reads one capture folder or ZIP: manifest, record, article text and,
 *   if asked, its time-stamp.
 * Why: Search and report need the same checked view of a capture.
 * Security/quality: The record and the article must have the hash the
 *   manifest lists; otherwise the capture is skipped as "changed".
 */
async function readOne(path: string, anchors: AnchorSource | undefined, withStamp: boolean, given?: () => Promise<Awaited<ReturnType<typeof openCapture>>>): Promise<CollectedCapture | SkippedCapture> {
  const id = basename(path);
  let source: Awaited<ReturnType<typeof openCapture>>;
  try {
    source = given === undefined ? await openCapture(path) : await given();
  } catch {
    return { id, reason: 'unreadable' };
  }
  const manifestBytes = await source.read(MANIFEST_NAME);
  if (manifestBytes === undefined) return { id, reason: 'no-manifest' };
  let manifest: { captureId?: unknown; files?: Array<{ path?: unknown; role?: unknown; sha256?: unknown }> };
  try {
    manifest = JSON.parse(new TextDecoder().decode(manifestBytes)) as typeof manifest;
  } catch {
    return { id, reason: 'unreadable' };
  }
  const listed = async (role: string): Promise<Uint8Array | undefined | 'changed'> => {
    const entry = manifest.files?.find((f) => f.role === role);
    if (entry === undefined || typeof entry.path !== 'string') return undefined;
    const bytes = await source.read(entry.path);
    if (bytes === undefined || createHash('sha256').update(bytes).digest('hex') !== entry.sha256) return 'changed';
    return bytes;
  };
  const recordBytes = await listed('evidence-json');
  if (recordBytes === undefined) return { id, reason: 'no-manifest' };
  if (recordBytes === 'changed') return { id, reason: 'changed' };
  const articleBytes = await listed('article-markdown');
  if (articleBytes === 'changed') return { id, reason: 'changed' };
  let record: EvidenceRecord;
  try {
    record = JSON.parse(new TextDecoder().decode(recordBytes)) as EvidenceRecord;
  } catch {
    return { id, reason: 'unreadable' };
  }
  const ids = record.page?.identifiers;
  const identifiers = ids === undefined ? [] : Object.values(ids).flatMap((list: readonly string[] | undefined) => (list ?? []).map(refang));
  const stamp = withStamp ? await savedStampTime(source, manifestBytes, anchors) : undefined;
  const captureId = typeof record.captureId === 'string' ? record.captureId : typeof manifest.captureId === 'string' ? manifest.captureId : undefined;
  return {
    path,
    id,
    ...(captureId === undefined ? {} : { captureId }),
    title: typeof record.title === 'string' ? record.title : '',
    url: typeof record.finalUrl === 'string' ? record.finalUrl : '',
    retrievedAt: record.retrieval?.retrievedAt ?? '',
    tlp: record.marking?.tlp ?? '',
    manifestSha256: createHash('sha256').update(manifestBytes).digest('hex'),
    ...(stamp === undefined ? {} : { timestamp: stamp }),
    record,
    body: articleBytes === undefined ? '' : stripSectionIds(stripFrontMatter(new TextDecoder().decode(articleBytes))).slice(0, MAX_BODY),
    identifiers,
  };
}

/** Tells whether a folder is a case (has case.json). */
async function isCase(dir: string): Promise<boolean> {
  return stat(join(dir, CASE_FILE)).then((s) => s.isFile(), () => false);
}

/**
 * What: Reads the selectors of a plain case, if it has any.
 * Why: Search and report mark hits for them.
 * Security/quality: The file must belong to this case (see core).
 */
export async function readCaseSelectors(dir: string, caseId: string): Promise<Selector[]> {
  const text = await readPlainText(join(dir, SELECTORS_FILE)).catch(() => undefined);
  if (text === undefined) return [];
  try {
    return [...parseSelectorsFile(text, caseId).selectors];
  } catch (error) {
    throw new SearchError('bad-selectors', (error as Error).message);
  }
}

/**
 * What: Collects the captures of a case, or of folders and single captures.
 * Why: "search --case" and the case report work on a case; plain "search"
 *   works on output folders.
 * Security/quality: See module comment (encrypted cases refused, only
 *   listed members of a case, checked files only). A case with a link or a
 *   special file in it is refused; the report, which names them, asks for it
 *   ("evenNotReal") and leaves out the captures concerned.
 */
export async function loadCollection(paths: readonly string[], options: { readonly withStamps?: boolean; readonly anchors?: AnchorSource; readonly evenNotReal?: boolean } = {}): Promise<Collection> {
  const found = (await Promise.all(paths.map(notRealEntries))).flat();
  if (found.length > 0 && options.evenNotReal !== true) throw new SearchError('not-real', found.join(', '));
  const captures: CollectedCapture[] = [];
  const skipped: SkippedCapture[] = [];
  const add = (got: CollectedCapture | SkippedCapture): void => {
    if ('reason' in got) skipped.push(got);
    else captures.push(got);
  };
  const onlyCase = paths.length === 1 ? paths[0] : undefined;
  if (onlyCase !== undefined && ((await isEncryptedCase(onlyCase)) || (await hasEncryptedFiles(onlyCase)))) throw new SearchError('encrypted', onlyCase);
  if (onlyCase !== undefined && (await isCase(onlyCase))) {
    let state: AnyCaseState;
    try {
      state = await readAnyCase(onlyCase, { evenNotReal: true });
    } catch (error) {
      throw new SearchError('broken-case', (error as Error).message);
    }
    // A case stored in OCFL is read through its store (members only, every
    // file digest-checked); the folder layout from its folders.
    const store = state.store;
    if (store !== undefined) {
      for (const m of state.members) add(await readOne(join(onlyCase, m.folder), options.anchors, options.withStamps === true, () => store.captureSource(m)));
    } else {
      const present = new Set((await captureFolders(onlyCase)).map((p) => basename(p)));
      for (const m of state.members) {
        if (touches(found, join(onlyCase, m.folder))) skipped.push({ id: m.folder, reason: 'unreadable' });
        else if (!present.has(m.folder)) skipped.push({ id: m.folder, reason: 'missing' });
        else add(await readOne(join(onlyCase, m.folder), options.anchors, options.withStamps === true));
      }
      const members = new Set(state.members.map((m) => m.folder));
      for (const name of present) if (!members.has(name)) skipped.push({ id: name, reason: 'not-in-case' });
    }
    return {
      kind: 'case',
      roots: [onlyCase],
      caseId: state.caseId,
      ...(state.title === undefined ? {} : { caseTitle: state.title }),
      captures,
      skipped,
      selectors: await readCaseSelectors(onlyCase, state.caseId),
    };
  }
  for (const p of paths) {
    if ((await isEncryptedCase(p)) || (await hasEncryptedFiles(p))) throw new SearchError('encrypted', p);
    // A case stored in OCFL among several paths: its members, read through
    // the store like a single case (its folders are not plain folders).
    if (await isCase(p)) {
      let state: AnyCaseState;
      try {
        state = await readAnyCase(p, { evenNotReal: true });
      } catch (error) {
        throw new SearchError('broken-case', (error as Error).message);
      }
      const store = state.store;
      if (store !== undefined) {
        for (const m of state.members) add(await readOne(join(p, m.folder), options.anchors, options.withStamps === true, () => store.captureSource(m)));
        continue;
      }
    }
    let found: string[];
    try {
      found = await captureFolders(p);
    } catch {
      throw new SearchError('not-found', p);
    }
    for (const f of found) add(await readOne(f, options.anchors, options.withStamps === true));
  }
  return { kind: 'folder', roots: [...paths], captures, skipped, selectors: [] };
}

/** One search result. */
export interface SearchHit {
  readonly capture: CollectedCapture;
  /** Title with hits between MARK_START and MARK_END. */
  readonly title: string;
  /** Short text around the best hit, marked the same way. */
  readonly snippet: string;
  /** Selectors this capture matches. */
  readonly selectors: readonly Selector[];
}

/**
 * What: Search index of one collection, held in memory.
 * Why: SQLite's full-text engine (FTS5, built into Node) ranks hits and
 *   cuts snippets well, without a new dependency.
 * Security/quality: In-memory database only; nothing is written to disk.
 *   Always close() it (the callers use try/finally).
 */
export class CollectionIndex {
  private readonly db: DatabaseSync;
  private readonly captures: readonly CollectedCapture[];

  private constructor(db: DatabaseSync, captures: readonly CollectedCapture[]) {
    this.db = db;
    this.captures = captures;
  }

  /**
   * What: Builds the index from the captures.
   * Why: Rebuilt each time from the packages, which stay the truth.
   * Security/quality: The engine is loaded only here, so other commands
   *   never touch it; a Node without FTS5 gets a clear error.
   */
  static async build(captures: readonly CollectedCapture[]): Promise<CollectionIndex> {
    const { DatabaseSync: Db } = await import('node:sqlite');
    const db = new Db(':memory:');
    try {
      db.exec("CREATE VIRTUAL TABLE docs USING fts5(title, url, body, identifiers, meta, tokenize = 'unicode61 remove_diacritics 2')");
    } catch (error) {
      db.close();
      throw new SearchError('no-fts', (error as Error).message);
    }
    const insert = db.prepare('INSERT INTO docs (rowid, title, url, body, identifiers, meta) VALUES (?, ?, ?, ?, ?, ?)');
    db.exec('BEGIN');
    for (const [i, c] of captures.entries()) {
      const page = c.record.page;
      const meta = [
        page?.description,
        page?.publisher,
        page?.section,
        ...(page?.authors ?? []),
        ...(page?.keywords ?? []),
        ...(c.record.tags ?? []),
        ...(c.record.topics ?? []).map((t) => `${t.scheme}:${t.code}${t.label === undefined ? '' : ` ${t.label}`}`),
        c.record.url,
      ].filter((v): v is string => typeof v === 'string');
      insert.run(i, unmark(c.title), unmark(c.url), unmark(c.body), unmark(c.identifiers.join(' ')), unmark(meta.join(' \n')));
    }
    db.exec('COMMIT');
    return new CollectionIndex(db, captures);
  }

  /**
   * What: Returns the captures that match every word or phrase of `input`,
   *   best first, with marked title and snippet.
   * Why: Entry point of "search".
   * Security/quality: The query is built from quoted phrases only.
   */
  search(input: string, limit = DEFAULT_LIMIT, selectors: readonly Selector[] = []): SearchHit[] {
    const query = ftsQuery(parseSearchQuery(input));
    const rows = this.db
      .prepare('SELECT rowid AS i, highlight(docs, 0, ?, ?) AS t, snippet(docs, -1, ?, ?, ?, 24) AS s FROM docs WHERE docs MATCH ? ORDER BY bm25(docs, 10.0, 4.0, 1.0, 8.0, 2.0) LIMIT ?')
      .all(MARK_START, MARK_END, MARK_START, MARK_END, '…', query, Math.max(1, Math.min(MAX_LIMIT, limit))) as Array<{ i: number; t: string; s: string }>;
    const bySelector = this.selectorHits(selectors);
    return rows.map((r) => ({
      capture: this.captures[r.i] as CollectedCapture,
      title: r.t,
      snippet: r.s,
      selectors: selectors.filter((s) => bySelector.get(s)?.has(r.i) === true),
    }));
  }

  /**
   * What: For each selector, the positions (in the capture list) of the
   *   captures it matches.
   * Why: Marks hits in the search and fills the report's selector table.
   * Security/quality: One quoted phrase per selector.
   */
  selectorHits(selectors: readonly Selector[]): Map<Selector, Set<number>> {
    const out = new Map<Selector, Set<number>>();
    const stmt = this.db.prepare('SELECT rowid AS i FROM docs WHERE docs MATCH ?');
    for (const s of selectors) out.set(s, new Set((stmt.all(selectorQuery(s)) as Array<{ i: number }>).map((r) => r.i)));
    return out;
  }

  /**
   * What: Marks every occurrence of the selectors in a short text (a title).
   * Why: The report shows titles with selector words marked.
   * Security/quality: Uses the index's own tokenizer through a temporary
   *   one-row table, so marking follows the same rules as matching.
   */
  markText(text: string, selectors: readonly Selector[]): string {
    if (selectors.length === 0 || text === '') return text;
    this.db.exec("CREATE VIRTUAL TABLE IF NOT EXISTS one USING fts5(t, tokenize = 'unicode61 remove_diacritics 2')");
    this.db.exec('DELETE FROM one');
    this.db.prepare('INSERT INTO one (rowid, t) VALUES (1, ?)').run(unmark(text));
    const query = selectors.map((s) => selectorQuery(s)).join(' OR ');
    const row = this.db.prepare('SELECT highlight(one, 0, ?, ?) AS h FROM one WHERE one MATCH ?').get(MARK_START, MARK_END, query) as { h: string } | undefined;
    return row?.h ?? unmark(text);
  }

  /** Frees the in-memory database. */
  close(): void {
    this.db.close();
  }
}

/**
 * What: Turns marked text into plain output with visible markers.
 * Why: The terminal shows hits as »word«; JSON keeps the same markers so
 *   scripts can find them.
 * Security/quality: Control and bidi characters of page text are replaced
 *   by spaces first, so a page cannot move the cursor or hide text.
 */
export function plainMarked(text: string, open = '»', close = '«'): string {
  return text
    .replace(/[\u0000-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2064\u2066-\u206F\uFEFF]/gu, ' ')
    .replace(/\s+/gu, ' ')
    .trim()
    .replaceAll(MARK_START, open)
    .replaceAll(MARK_END, close);
}
