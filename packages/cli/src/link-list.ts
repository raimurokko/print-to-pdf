/**
 * What: Reads a link list: one address per line, "#" starts a comment line.
 * Why: The command-line tool saves many pages in one run.
 * Security/quality: Only http and https addresses are accepted; every other
 *   line is reported with its line number so nothing is skipped silently.
 *   Duplicate addresses are saved once.
 */
import { parseWebUrl } from '@print-to-pdf/core';

/** Result of parsing a link list. */
export interface LinkList {
  readonly urls: readonly string[];
  readonly skipped: ReadonlyArray<{ readonly line: number; readonly text: string }>;
}

/**
 * What: Parses the text of a link list.
 * Why: Kept free of file access so it is easy to test.
 * Security/quality: Strips a byte order mark, handles Windows line ends,
 *   ignores inline whitespace and keeps the first of duplicate addresses.
 */
export function parseLinkList(text: string): LinkList {
  const urls: string[] = [];
  const seen = new Set<string>();
  const skipped: Array<{ line: number; text: string }> = [];
  const lines = text.replace(/^\uFEFF/u, '').split(/\r?\n/u);
  lines.forEach((raw, index) => {
    const line = raw.trim();
    if (line === '' || line.startsWith('#')) return;
    const url = parseWebUrl(line);
    if (url === undefined) {
      skipped.push({ line: index + 1, text: line });
      return;
    }
    if (!seen.has(url.href)) {
      seen.add(url.href);
      urls.push(url.href);
    }
  });
  return { urls, skipped };
}
