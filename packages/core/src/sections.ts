/**
 * What: Gives every block of the article text (heading, paragraph, list,
 *   quote, table, code) a stable section identifier and lists them.
 * Why: Summaries written later by people or language models must be able to
 *   point to the exact passage they rely on. A number by position would
 *   change when a site adds a paragraph; an identifier made from the block's
 *   own text stays the same as long as the passage itself is unchanged, also
 *   in a later capture of the same page.
 * Security/quality: The identifier is the start of a SHA-256 over the block
 *   text after Unicode normalisation (NFC) and whitespace folding. It reveals
 *   nothing that the text does not already show. Identifiers are written as
 *   HTML comments on their own line, so they stay invisible in Markdown
 *   viewers, cannot break the surrounding formatting and cannot be confused
 *   with page content outside code. Only the first MAX_LISTED_SECTIONS
 *   blocks get an identifier, which bounds both time and size. Page text is
 *   never removed or changed; a comment that looks like an identifier inside
 *   a code block stays as the page had it, so consumers take identifiers
 *   from the record's section list, not by searching the file.
 */

/** Most blocks that get an identifier; later blocks are kept without one. */
export const MAX_LISTED_SECTIONS = 2000;

/** Kinds of Markdown block a section can be. */
export const SECTION_KINDS = ['heading', 'paragraph', 'list', 'quote', 'table', 'code', 'image', 'other'] as const;
/** What kind of Markdown block a section is. */
export type SectionKind = (typeof SECTION_KINDS)[number];

/** One section of the article text, as listed in the evidence record. */
export interface ArticleSection {
  /** Identifier such as "s-1a2b3c4d", or "s-1a2b3c4d-2" for repeated text. */
  readonly id: string;
  readonly kind: SectionKind;
  /** Heading level 1–6, for headings only. */
  readonly level?: number;
  /** SHA-256 of the normalised block text, to check a quoted passage. */
  readonly sha256: string;
}

/** Form of a section identifier. */
export const SECTION_ID = /^s-[0-9a-f]{8}(?:-[1-9][0-9]{0,4})?$/u;

/** A marker line as addSectionIds writes it: "<!-- s-1a2b3c4d -->". */
const SECTION_MARKER_LINE = new RegExp(`^<!-- (?:${SECTION_ID.source.slice(1, -1)}) -->$`, 'u');

/**
 * What: Removes the section marker lines from an article's Markdown and
 *   leaves every other line as it was.
 * Why: The markers are anchors for citing, not page text. Search must not
 *   index them, or a query such as "s" or a prefix like "c2*" would match
 *   random identifiers and mark captures as hits that never said so.
 * Security/quality: Only whole lines of the exact written form are taken
 *   out, so page text that merely mentions a comment stays searchable.
 *   The evidence files themselves are never changed; this is for reading.
 */
export function stripSectionIds(markdown: string): string {
  return markdown
    .split('\n')
    .filter((line) => !SECTION_MARKER_LINE.test(line.replace(/\r$/u, '')))
    .join('\n');
}

/**
 * What: Splits Markdown into blocks separated by blank lines, keeping fenced
 *   code blocks whole.
 * Why: A section is one block; code must never be split.
 * Security/quality: Follows CommonMark for fences: a fence opened with
 *   three or more backticks or tildes is closed only by a line of the same
 *   character, at least as long, and nothing else. A shorter fence inside
 *   code (common when code shows Markdown) therefore cannot end the block
 *   early and let code lines pass as page text.
 */
function splitBlocks(markdown: string): string[] {
  const out: string[] = [];
  let current: string[] = [];
  let fence: { char: string; length: number } | undefined;
  for (const line of markdown.split('\n')) {
    const mark = /^ {0,3}(`{3,}|~{3,})(.*)$/u.exec(line);
    if (fence === undefined && mark !== null && !(mark[1]!.startsWith('`') && mark[2]!.includes('`'))) {
      fence = { char: mark[1]![0]!, length: mark[1]!.length };
    } else if (fence !== undefined && mark !== null && mark[1]![0] === fence.char && mark[1]!.length >= fence.length && mark[2]!.trim() === '') {
      fence = undefined;
    }
    if (fence === undefined && line.trim() === '') {
      if (current.length > 0) out.push(current.join('\n'));
      current = [];
    } else {
      current.push(line);
    }
  }
  if (current.length > 0) out.push(current.join('\n'));
  return out;
}

/**
 * What: Names the kind of a block from its first line.
 * Why: Readers of the list can pick headings or paragraphs without parsing
 *   Markdown again.
 * Security/quality: Pure helper; unknown forms become "other".
 */
function kindOf(block: string): { kind: SectionKind; level?: number } {
  const first = block.trimStart();
  const heading = /^(#{1,6})\s/u.exec(first);
  if (heading !== null) return { kind: 'heading', level: heading[1]!.length };
  if (/^(```|~~~)/u.test(first)) return { kind: 'code' };
  if (/^>/u.test(first)) return { kind: 'quote' };
  if (/^([-*+]|\d{1,9}[.)])\s/u.test(first)) return { kind: 'list' };
  if (/^\|/u.test(first)) return { kind: 'table' };
  if (/^!\[[^\]]*\]\([^)]*\)\s*$/u.test(first)) return { kind: 'image' };
  if (/^<!--/u.test(first)) return { kind: 'other' };
  return { kind: 'paragraph' };
}

/**
 * What: The text that is hashed for a block.
 * Why: The same passage must give the same identifier even if a site
 *   changes line breaks or uses another Unicode form of the same letters.
 * Security/quality: NFC and folding of all whitespace runs to one space;
 *   nothing else is changed, so different wording gives a different value.
 */
export function normaliseSectionText(block: string): string {
  return block.normalize('NFC').replace(/\s+/gu, ' ').trim();
}

/**
 * What: Computes SHA-256 of text as lower-case hexadecimal.
 * Why: Shared by the command line and the browser extension.
 * Security/quality: Web Crypto, available in Node and extensions.
 */
async function sha256Text(text: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * What: Adds a section identifier before each block of the article text
 *   and returns the text together with the list of sections.
 * Why: See the module comment; both the Markdown file and the record carry
 *   the identifiers, so a passage can be found from either side.
 * Security/quality: Runs once on freshly extracted text; it never drops or
 *   changes a block. Repeated blocks get "-2", "-3" in order. Only the first
 *   MAX_LISTED_SECTIONS blocks are hashed and marked; the rest follow
 *   unchanged, so a page of many tiny blocks cannot blow up time or size.
 */
export async function addSectionIds(markdown: string): Promise<{ markdown: string; sections: ArticleSection[] }> {
  const blocks = splitBlocks(markdown);
  const seen = new Map<string, number>();
  const parts: string[] = [];
  const sections: ArticleSection[] = [];
  for (const block of blocks) {
    if (sections.length >= MAX_LISTED_SECTIONS) {
      parts.push(block);
      continue;
    }
    const sha256 = await sha256Text(normaliseSectionText(block));
    const base = `s-${sha256.slice(0, 8)}`;
    const count = (seen.get(base) ?? 0) + 1;
    seen.set(base, count);
    const id = count === 1 ? base : `${base}-${count}`;
    parts.push(`<!-- ${id} -->`, block);
    const { kind, level } = kindOf(block);
    sections.push(Object.freeze({ id, kind, ...(level === undefined ? {} : { level }), sha256 }));
  }
  return { markdown: parts.join('\n\n'), sections };
}
