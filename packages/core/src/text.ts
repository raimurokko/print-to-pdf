/**
 * What: Small, shared helpers that clean text and URLs taken from web pages.
 * Why: Page titles and URLs are controlled by third parties. They end up in
 *   file names, PDF headers and evidence records, so every path cleans them
 *   the same way.
 * Security/quality: Removes invisible and direction-changing characters that
 *   could make a title or file name look different from what it is, and drops
 *   login data from URLs before they are printed or stored.
 */

/**
 * Control characters (C0, DEL, C1) plus Unicode format characters that change
 * text direction or hide content: bidi embeddings/overrides/isolates, zero-width
 * characters, word joiner, BOM, soft hyphen and the line/paragraph separators.
 */
const INVISIBLE = /[\u0000-\u001F\u007F-\u009F\u00AD\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2064\u2066-\u206F\uFEFF]/gu;

/**
 * What: Removes control, bidi and zero-width characters and collapses runs of
 *   whitespace into one space; also normalises to Unicode NFC.
 * Why: Titles often contain line breaks or non-breaking spaces; bidi overrides
 *   can disguise text (for example "evil\u202Efdp.exe"). NFC makes "ü" one code
 *   point on every system, which matters for file names on macOS and Windows.
 * Security/quality: Defends against visual spoofing in headers and file names.
 */
export function cleanText(value: string): string {
  return value.normalize('NFC').replace(INVISIBLE, ' ').replace(/\s+/gu, ' ').trim();
}

/**
 * What: Parses a string as an http or https URL.
 * Why: The tool only saves web pages; other schemes (file:, javascript:,
 *   data:, chrome:) are not evidence of a public web page.
 * Security/quality: Returns undefined instead of throwing, so callers decide
 *   how to handle bad input; never returns a non-web URL.
 */
export function parseWebUrl(value: string): URL | undefined {
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch {
    return undefined;
  }
  return url.protocol === 'http:' || url.protocol === 'https:' ? url : undefined;
}

/**
 * What: Returns the URL as text without user name and password.
 * Why: A URL such as "https://user:secret@example.com/" must never be printed
 *   into a PDF or stored in an evidence record.
 * Security/quality: Privacy measure; the rest of the URL (path, query,
 *   fragment) stays exactly as visited, because the evidence must show the
 *   real address.
 */
export function redactUrl(url: URL): string {
  const copy = new URL(url.href);
  copy.username = '';
  copy.password = '';
  return copy.href;
}
