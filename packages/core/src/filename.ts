/**
 * What: Derives a readable, safe PDF file name from a page URL, with the page
 *   title and the host name as fallbacks, and resolves name collisions.
 * Why: Saved evidence should be findable by its headline. News URLs usually
 *   carry the headline as a slug ("Jugendherbergen-warnen-...-11558144.html"),
 *   so the slug without the article ID is the most faithful short name.
 * Security/quality: Page URLs and titles are untrusted. The result never
 *   contains path separators, characters that macOS or Windows reject,
 *   control or bidi characters, reserved Windows device names, or a leading
 *   dot, and its length is capped in bytes so it fits every common file system.
 */

import { cleanText, parseWebUrl } from './text.ts';

/**
 * Longest base name in UTF-8 bytes. File systems allow 255 bytes (APFS, ext4)
 * or 255 UTF-16 units (NTFS); 200 leaves room for a collision suffix such as
 * " (9999)" and the longest extension used next to it (".json").
 */
export const MAX_BASE_BYTES = 200;

/** Name used when neither URL, title nor host give anything usable. */
const LAST_RESORT = 'webpage';

/** File extensions of server-generated pages that say nothing about content. */
const PAGE_EXTENSION = /\.(?:s?html?|xhtml|php\d?|aspx?|jspx?|cfm|cgi|pl|do|action)$/iu;

/**
 * Last path segments that only select a view of the same article. They are
 * skipped so that "/story/komplettansicht" or "/story/index.html" yield "story".
 */
const VIEW_SEGMENTS = new Set(['index', 'default', 'amp', 'print', 'druckversion', 'komplettansicht', 'all']);

/** Segments that name a section, not an article; never used as a file name. */
const GENERIC_SEGMENTS = new Set([
  'home', 'start', 'main', 'news', 'article', 'articles', 'artikel', 'blog', 'post', 'posts',
  'page', 'pages', 'seite', 'story', 'stories', 'meldung', 'meldungen', 'nachrichten', 'aktuell',
]);

/**
 * Trailing article identifiers, removed in this order:
 * - Spiegel style "-a-<uuid>" or "-a-<number of five or more digits>",
 * - Golem style "-<yymm>-<id>",
 * - a generic separator followed by five or more digits ("-11558144").
 * Five digits keep short numbers that belong to the headline ("Top-10",
 * "Windows-11", "Mai-2024").
 */
const ARTICLE_ID_PATTERNS: readonly RegExp[] = [
  /-a-(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d{5,})$/iu,
  /-\d{4}-\d{5,}$/u,
  /[-_.]\d{5,}$/u,
];

/** Characters that macOS (":" in Finder, "/") or Windows reject in file names. */
const FORBIDDEN_CHARS = /[<>:"/\\|?*]/gu;

/** Windows device names, reserved with or without an extension. */
const WINDOWS_RESERVED = /^(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(?:\..*)?$/iu;

/** Separators between a headline and a site name in page titles. */
const TITLE_SEPARATOR = /\s+(\||-|–|—|·|::)\s+/gu;

const encoder = new TextEncoder();
const graphemes = new Intl.Segmenter(undefined, { granularity: 'grapheme' });

/**
 * What: Tells whether text contains at least one letter (any script).
 * Why: Segments such as "123" or "2024-12" are IDs or dates, not names.
 * Security/quality: Unicode-aware, so umlauts and non-Latin titles count.
 */
function hasLetter(value: string): boolean {
  return /\p{L}/u.test(value);
}

/**
 * What: Decodes percent-encoding in a URL path segment.
 * Why: Umlauts arrive as "%C3%BC" and should appear as "ü" in the name.
 * Security/quality: Malformed sequences do not throw; the raw text is kept
 *   and cleaned like any other input. Decoded "/" or "\" are replaced later.
 */
function decodeSegment(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

/**
 * What: Cuts text to at most `maxBytes` UTF-8 bytes without splitting a
 *   character or a grapheme (for example a letter with a combining accent or
 *   an emoji sequence).
 * Why: File name limits are counted in bytes; cutting inside a character
 *   would leave invalid or visibly broken text.
 * Security/quality: Guarantees the length limit for any input.
 */
export function truncateUtf8(value: string, maxBytes: number): string {
  if (encoder.encode(value).length <= maxBytes) return value;
  let out = '';
  let used = 0;
  for (const { segment } of graphemes.segment(value)) {
    const size = encoder.encode(segment).length;
    if (used + size > maxBytes) break;
    out += segment;
    used += size;
  }
  return out;
}

/**
 * What: Turns arbitrary text into a safe file base name (no extension).
 * Why: One place enforces every file-system rule, whatever the source of the
 *   text (slug, title, host).
 * Security/quality: Strips invisible and bidi characters, replaces forbidden
 *   characters and whitespace with "-", removes leading dots (hidden files)
 *   and trailing dots or spaces (rejected by Windows), defuses reserved device
 *   names and caps the length in bytes. Returns "" if nothing usable remains.
 */
export function sanitizeBaseName(value: string): string {
  const trimEdges = (s: string) => s.replace(/^[-._\s]+|[-._\s]+$/gu, '');
  // Dots become hyphens: the only dot in a file name is the one before its
  // ending, because extra dots confuse some programs and file dialogs.
  let name = cleanText(value).replace(FORBIDDEN_CHARS, '-').replace(/\./gu, '-').replace(/\s+/gu, '-').replace(/-{2,}/gu, '-');
  name = trimEdges(truncateUtf8(trimEdges(name), MAX_BASE_BYTES - 1));
  return WINDOWS_RESERVED.test(name) ? `_${name}` : name;
}

/**
 * What: Removes known trailing article-ID patterns from a slug.
 * Why: The ID is noise for a human reader and the user wants the full
 *   headline without it.
 * Security/quality: Each pattern is anchored at the end and applied once, so
 *   no headline words in the middle are touched.
 */
function stripArticleId(slug: string): string {
  let out = slug;
  for (const pattern of ARTICLE_ID_PATTERNS) out = out.replace(pattern, '');
  return out;
}

/**
 * What: Picks the article slug from a URL path, or "" if there is none.
 * Why: The last meaningful path segment is the headline slug on almost all
 *   news sites; the query string and fragment are ignored.
 * Security/quality: Works on the parsed path only, so a "?" or "#" in the
 *   address can never leak into the file name.
 */
function nameFromPath(url: URL): string {
  const segments = url.pathname.split('/').filter((s) => s.length > 0);
  for (let i = segments.length - 1; i >= 0; i -= 1) {
    const segment = cleanText(decodeSegment(segments[i] ?? '')).replace(PAGE_EXTENSION, '');
    if (VIEW_SEGMENTS.has(segment.toLowerCase())) continue;
    const slug = stripArticleId(segment);
    if (!hasLetter(slug) || GENERIC_SEGMENTS.has(slug.toLowerCase())) return '';
    return sanitizeBaseName(slug);
  }
  return '';
}

/**
 * What: Returns the meaningful labels of a host name, for example "heise" for
 *   "www.heise.de".
 * Why: Used to recognise the site name at the end of a page title.
 * Security/quality: Drops "www" and the top-level domain; ignores labels
 *   shorter than three characters to avoid accidental matches.
 */
function hostLabels(hostname: string): string[] {
  const labels = hostname.toLowerCase().split('.').filter((l) => l.length > 0 && l !== 'www');
  return labels.slice(0, -1).filter((l) => l.length >= 3);
}

/**
 * What: Removes a site name from the end of a page title, for example
 *   " | heise online" or " - DER SPIEGEL".
 * Why: The site is already recorded in the URL; the file name should hold
 *   the headline only.
 * Security/quality: A part after " | " is always treated as site name (the
 *   usual convention). A part after " - ", " – ", " — ", " · " or " :: " is
 *   removed only if it contains the site's host label, so headlines such as
 *   "Angriff auf X - was wir wissen" stay intact. At most two parts are removed
 *   and the headline itself is never emptied.
 */
export function stripSiteSuffix(title: string, hostname = ''): string {
  const labels = hostLabels(hostname);
  let out = cleanText(title);
  for (let round = 0; round < 2; round += 1) {
    const matches = [...out.matchAll(TITLE_SEPARATOR)];
    const last = matches.at(-1);
    if (last === undefined || last.index === undefined) break;
    const head = out.slice(0, last.index).trim();
    const tail = out.slice(last.index + last[0].length).toLowerCase().replace(/\s+/gu, '');
    const isSite = last[1] === '|' || labels.some((label) => tail.includes(label));
    if (!isSite || !hasLetter(head)) break;
    out = head;
  }
  return out;
}

/**
 * What: Builds the PDF file name for a page, for example
 *   "Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing.pdf".
 * Why: Order of preference: URL slug (full headline, no ID), then the page
 *   title without site suffix, then the host name, then "webpage".
 * Security/quality: Always returns a safe, non-empty name ending in ".pdf".
 *   Never throws, even for invalid URLs.
 */
export function filenameFromUrl(url: string, title?: string): string {
  return `${baseNameFromUrl(url, title)}.pdf`;
}

/**
 * What: Same as filenameFromUrl, but without the extension.
 * Why: The base name is shared by the PDF and its JSON sidecar.
 * Security/quality: See filenameFromUrl.
 */
export function baseNameFromUrl(url: string, title?: string): string {
  const parsed = parseWebUrl(url);
  const host = parsed?.hostname ?? '';
  const fromPath = parsed === undefined ? '' : nameFromPath(parsed);
  if (fromPath !== '') return fromPath;
  if (title !== undefined) {
    const fromTitle = sanitizeBaseName(stripSiteSuffix(title, host));
    if (fromTitle !== '' && hasLetter(fromTitle)) return fromTitle;
  }
  const fromHost = sanitizeBaseName(host.replace(/^www\./iu, ''));
  return fromHost !== '' ? fromHost : LAST_RESORT;
}

/**
 * What: Returns the name of the JSON evidence sidecar for a PDF name.
 * Why: The record must sit next to its PDF and be found by name.
 * Security/quality: Only swaps the extension; the base name stays identical,
 *   including any collision suffix.
 */
export function sidecarFilename(pdfName: string): string {
  return /\.pdf$/iu.test(pdfName) ? pdfName.replace(/\.pdf$/iu, '.json') : `${pdfName}.json`;
}

/**
 * What: Returns `name`, or the first free variant "name (1).pdf",
 *   "name (2).pdf", … that is not taken.
 * Why: Two articles can share a slug, and an earlier capture must never be
 *   overwritten: it may already serve as evidence. The " (n)" form is the one
 *   Chrome uses for downloads, so the command-line tool and the browser
 *   extension name duplicates the same way.
 * Security/quality: Compares case-insensitively and in NFC, because the
 *   default file systems on macOS and Windows do. `taken` can be a set of
 *   existing names or a check function (for example one that also looks for
 *   the sidecar). Gives up after 9999 tries instead of looping forever.
 */
export function uniqueFilename(name: string, taken: ReadonlySet<string> | ((candidate: string) => boolean)): string {
  const key = (s: string) => s.normalize('NFC').toLowerCase();
  let isTaken: (candidate: string) => boolean;
  if (typeof taken === 'function') {
    isTaken = taken;
  } else {
    const keys = new Set([...taken].map(key));
    isTaken = (candidate) => keys.has(key(candidate));
  }
  const dot = name.lastIndexOf('.');
  const stem = dot > 0 ? name.slice(0, dot) : name;
  const ext = dot > 0 ? name.slice(dot) : '';
  for (let n = 0; n <= 9999; n += 1) {
    const candidate = n === 0 ? name : `${stem} (${n})${ext}`;
    if (!isTaken(candidate)) return candidate;
  }
  throw new Error(`No free file name for ${name}`);
}

/** Deepest subfolder accepted for downloads. */
const MAX_SUBFOLDER_DEPTH = 5;

/**
 * What: Cleans a user-entered subfolder such as "Belege/Cyber" into a safe,
 *   relative path with "/" separators, or "" for none.
 * Why: The browser extension may only save inside the Downloads folder; the
 *   user chooses a subfolder there.
 * Security/quality: Removes "." and ".." parts, empty parts and leading
 *   slashes, so the path can never leave the Downloads folder. Each part is
 *   cleaned like a file name, and the depth is limited.
 */
export function sanitizeSubfolder(value: string): string {
  return value
    .split(/[/\\]+/u)
    .map((part) => part.trim())
    .filter((part) => part !== '' && part !== '.' && part !== '..')
    .map((part) => sanitizeBaseName(part))
    .filter((part) => part !== '')
    .slice(0, MAX_SUBFOLDER_DEPTH)
    .join('/');
}
