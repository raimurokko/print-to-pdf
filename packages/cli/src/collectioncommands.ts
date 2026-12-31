/**
 * What: The commands "search", "case selectors" and "case report": reads
 *   the options, calls search.ts, caseselectors.ts and casereport.ts and
 *   prints the results in plain words (and as JSON lines with --json).
 * Why: Keeps the main command runner small; these commands share the way
 *   they report problems.
 * Security/quality: Every known failure becomes a short message and exit
 *   code 2 (usage) instead of a stack trace; page text in hits is printed
 *   only after control and bidi characters were removed (plainMarked), so
 *   a page cannot change the terminal.
 */
import { displaySelector, SelectorError, type Locale } from '@print-to-pdf/core';
import { changeSelectors } from './caseselectors.ts';
import { writeCaseReport } from './casereport.ts';
import { type CollectionMessages, collectionMessages } from './collectionmessages.ts';
import type { Proxy } from './netpath.ts';
import { CollectionIndex, loadCollection, plainMarked, SearchError } from './search.ts';
import { shownMessages } from './showntext.ts';
import type { TrustedLists } from './trustedlist.ts';
import type { Validator } from './validate.ts';

/** Where text goes, and how JSON events are sent. */
export interface CommandIo {
  readonly out: (line: string) => void;
  readonly err: (line: string) => void;
  readonly emit: (type: string, fields: Record<string, unknown>) => void;
}

/** Exit codes, as in run.ts. */
const OK = 0;
const SOME_FAILED = 1;
const USAGE = 2;

/**
 * What: Turns a known error into a message; unknown errors pass through.
 * Why: One place for the wording of search, selector and report problems.
 * Security/quality: Only the error's reason and a short detail are shown.
 */
function known(error: unknown, t: CollectionMessages): string | undefined {
  if (error instanceof SearchError) return t.problem(error.reason, error.message);
  if (error instanceof SelectorError) return t.badQuery(error.reason, error.message);
  return undefined;
}

/**
 * What: Runs "search".
 * Why: Finds captures by word, phrase or identifier in a case or folders.
 * Security/quality: The index lives in memory and is always closed.
 */
export async function runSearch(search: { readonly query: string; readonly paths: readonly string[]; readonly limit: number }, defaultPaths: readonly string[], locale: Locale, io: CommandIo): Promise<number> {
  const { messages: t, original } = shownMessages(collectionMessages(locale));
  const paths = search.paths.length > 0 ? search.paths : defaultPaths;
  try {
    const collection = await loadCollection(paths);
    for (const s of collection.skipped) io.err(t.skipped(s.id, t.skipReason[s.reason] ?? s.reason));
    const index = await CollectionIndex.build(collection.captures);
    try {
      const hits = index.search(search.query, search.limit, collection.selectors);
      const query = plainMarked(search.query);
      if (hits.length === 0) io.out(t.searchNone(query, collection.captures.length));
      else io.out(t.searchHeader(hits.length, query, paths.join(', ')));
      for (const [i, hit] of hits.entries()) {
        io.out(t.searchHit(i + 1, plainMarked(hit.title === '' ? hit.capture.id : hit.title), plainMarked(hit.capture.url), hit.capture.retrievedAt));
        if (hit.snippet !== '') io.out(t.searchSnippet(plainMarked(hit.snippet)));
        if (hit.selectors.length > 0) io.out(t.searchSelectors(hit.selectors.map(displaySelector).join(', ')));
        io.out(t.searchFolder(hit.capture.path));
      }
      io.emit('search', {
        query: search.query,
        ...(collection.caseId === undefined ? {} : { caseId: collection.caseId }),
        searched: collection.captures.length,
        hits: hits.map((hit) => ({
          folder: hit.capture.path,
          id: hit.capture.id,
          ...(hit.capture.captureId === undefined ? {} : { captureId: hit.capture.captureId }),
          title: plainMarked(hit.title, '[[', ']]'),
          url: hit.capture.url,
          retrievedAt: hit.capture.retrievedAt,
          snippet: plainMarked(hit.snippet, '[[', ']]'),
          selectors: hit.selectors.map((s) => ({ value: displaySelector(s), kind: s.kind })),
        })),
        skipped: collection.skipped,
      });
      return OK;
    } finally {
      index.close();
    }
  } catch (error) {
    const text = known(error, t);
    if (text === undefined) throw error;
    io.err(text);
    io.emit('error', { code: 'usage', message: original(text) });
    return USAGE;
  }
}

/**
 * What: Runs "case selectors <case> [list|add|remove] [values …]".
 * Why: Keeps the selector list of a case.
 * Security/quality: Changes go through caseselectors.ts (checked case,
 *   private file, written in one step).
 */
export async function runCaseSelectors(dir: string, action: 'list' | 'add' | 'remove', values: readonly string[], locale: Locale, io: CommandIo): Promise<number> {
  const { messages: t, original } = shownMessages(collectionMessages(locale));
  try {
    const r = await changeSelectors(dir, action, values);
    if (r.added !== undefined) io.out(t.selectorsAdded(r.added.length));
    if (r.removed !== undefined) io.out(t.selectorsRemoved(r.removed.length));
    for (const u of r.unknown ?? []) io.err(t.selectorUnknown(u));
    if (r.selectors.length === 0) io.out(t.selectorsNone);
    else {
      io.out(t.selectorsHeader(r.selectors.length));
      for (const s of r.selectors) io.out(t.selectorLine(displaySelector(s), s.kind, s.addedAt));
    }
    if (action !== 'list' && r.selectors.length > 0) io.err(t.selectorsPrivate);
    io.emit('case', {
      action: 'selectors',
      selectors: r.selectors.map((s) => ({ value: displaySelector(s), kind: s.kind, addedAt: s.addedAt })),
      ...(r.added === undefined ? {} : { added: r.added.length }),
      ...(r.removed === undefined ? {} : { removed: r.removed.length }),
    });
    return (r.unknown ?? []).length > 0 ? SOME_FAILED : OK;
  } catch (error) {
    const text = known(error, t);
    if (text === undefined) throw error;
    io.err(text);
    io.emit('error', { code: 'usage', message: original(text) });
    return USAGE;
  }
}

/**
 * What: Runs "case report <case> [--out <file>]".
 * Why: Writes the case report as PDF/A.
 * Security/quality: A case that fails its check still gets a report (with
 *   the findings on the cover), but the exit code says it failed.
 */
export async function runCaseReport(dir: string, options: { readonly locale: Locale; readonly validator: Validator; readonly out?: string; readonly chromePath?: string; readonly proxy?: Proxy; readonly lists?: TrustedLists }, io: CommandIo): Promise<number> {
  const { messages: t, original } = shownMessages(collectionMessages(options.locale));
  try {
    const r = await writeCaseReport(dir, options);
    io.out(t.reportWritten(r.file, r.members, r.sha256));
    io.out(t.reportPdfA(r.pdfa.target, r.pdfa.validated && r.pdfa.result === 'pass'));
    if (!r.checkOk) io.err(t.reportCheckFailed);
    io.emit('case', { action: 'report', file: r.file, sha256: r.sha256, members: r.members, checkOk: r.checkOk, selectorHits: r.selectorHits, pdfa: r.pdfa });
    return r.checkOk ? OK : SOME_FAILED;
  } catch (error) {
    const text = known(error, t) ?? (/chrome|browser|executable/iu.test((error as Error).message) ? collectionMessages(options.locale).reportNeedsChrome((error as Error).message) : undefined);
    if (text === undefined) throw error;
    io.err(text);
    io.emit('error', { code: 'usage', message: original(text) });
    return USAGE;
  }
}
