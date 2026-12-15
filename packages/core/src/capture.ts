/**
 * What: The complete capture of one open page: print it to PDF through the
 *   DevTools protocol, add document information, compute the checksum and
 *   suggest a file name.
 * Why: The command-line tool (through puppeteer) and the browser extension
 *   (through chrome.debugger) both speak the same protocol. Passing a small
 *   "send" function lets both run exactly this code, so their PDFs and
 *   records cannot drift apart.
 * Security/quality: Everything read from the page (title, address) is
 *   treated as untrusted and checked. The print media emulation is always
 *   reset afterwards, so a page in the user's own browser is left as it was.
 */

import { tdmLine, type TdmClaim, type TdmEvidence } from './tdm.ts';
import { toPdfA, type PdfALevel, type PdfAttachment } from './pdf-metadata.ts';
import {
  buildEvidenceRecord, buildPdfDocumentInfo, sha256Hex, type AdBlocking, type CaptureEffect, type Collector, type CaptureSource, type ClockInfo, type PageRecord, type WebArchiveInfo, type EvidenceFile, type EvidenceRecord,
  type PdfDocumentInfo,
} from './evidence.ts';
import { DEFAULT_TLP, type Rating, type TlpLabel } from './marking.ts';
import type { NetworkEvidence } from './network.ts';
import type { Topic } from './classification.ts';
import { baseNameFromUrl, filenameFromUrl } from './filename.ts';
import type { Locale } from './messages.ts';
import { buildPrintSettings } from './print-options.ts';
import { parseWebUrl } from './text.ts';
import { formatIsoWithOffset, localOffsetMinutes } from './time.ts';
import { looksLikeBotCheck } from './botcheck.ts';
import { redactClientAddress } from './clientaddress.ts';
import { articleMarkdown, extractPage } from './extract.ts';
import { addSectionIds, type ArticleSection } from './sections.ts';
import { findIdentifiers } from './identifiers.ts';
import { captureFullScreenshot, captureMhtml, MAX_SCREENSHOT_HEIGHT } from './archive.ts';

/**
 * PDF/A level written when no validator decides: "U" (Unicode text). Browser
 * PDFs map all text to Unicode, but symbol fonts often use private code
 * points, which level "A" does not accept without extra markup.
 */
const DEFAULT_LEVEL: PdfALevel = 'U';

/** Sends one DevTools protocol command and resolves with its result. */
export type CdpSend = (method: string, params?: Record<string, unknown>) => Promise<unknown>;

/** Options for capturePage. */
export interface CaptureOptions {
  /** Address that was asked for (before redirects); defaults to the page's address. */
  readonly requestedUrl?: string;
  readonly locale: Locale;
  /** TLP label printed on every page and stored in the record (default TLP:CLEAR). */
  readonly tlp?: TlpLabel;
  /** Clock, replaceable in tests. */
  readonly now?: () => Date;
  /**
   * Script from buildExtractorScript. With it, the article text, page facts
   * and identifiers are read before printing; without it, they are skipped.
   */
  readonly extractor?: string;
  /** Also save the page as MHTML (screen view, before printing). */
  readonly mhtml?: boolean;
  /** Also save a PNG screenshot of the whole page (screen view). */
  readonly screenshot?: boolean;
}

/** Result of one capture, before it is written anywhere. */
export interface Capture {
  /** Final PDF bytes: PDF/A-2 (level U unless rebuilt), with document information. */
  readonly pdf: Uint8Array;
  /** TLP label printed on the pages; the record must carry the same one. */
  readonly tlp: TlpLabel;
  /** PDF/A level claimed in `pdf`. */
  readonly pdfaLevel: PdfALevel;
  /** The browser's own bytes, kept to rebuild other PDF/A levels or PDF/A-3. */
  readonly rawPdf: Uint8Array;
  /** Document information written into the PDF. */
  readonly docInfo: PdfDocumentInfo;
  readonly sha256: string;
  /** Suggested file name; the caller still resolves collisions. */
  readonly suggestedName: string;
  /** File name without extension, shared by all files of the capture. */
  readonly baseName: string;
  readonly url: string;
  readonly finalUrl: string;
  /** True if the user's IP address was removed from finalUrl. */
  readonly finalUrlRedacted?: boolean;
  readonly title: string;
  readonly retrievedAt: Date;
  readonly offsetMinutes: number;
  /** Page facts, identifiers and a note, if the page was read. */
  readonly page?: PageRecord;
  /** Article text as Markdown (without front matter), if found. */
  readonly articleBody?: string;
  /** Blocks removed from the article Markdown by the noise rules. */
  readonly articleCleanedBlocks?: number;
  /** Section identifiers of the article text (see sections.ts). */
  readonly articleSections?: readonly ArticleSection[];
  /** TDMRep meta elements of the page, if set; summed up by the front end. */
  readonly tdmMeta?: TdmClaim;
  /** The page as MHTML, if asked for and made. */
  readonly mhtml?: Uint8Array;
  /** PNG of the whole page in screen view, if asked for and made. */
  readonly screenshot?: Uint8Array;
  /** Why an asked-for extra file is missing or cut (front ends word it). */
  readonly notes: readonly CaptureNote[];
}

/** A problem with an extra file; `detail` is the browser's own reason. */
export type CaptureNote =
  | { readonly kind: 'mhtml-failed' | 'screenshot-failed'; readonly detail: string }
  // The page shows a bot check instead of its content (see botcheck.ts).
  | { readonly kind: 'bot-check' }
  // The user's IP address was removed from the page address (see clientaddress.ts).
  | { readonly kind: 'address-redacted' }
  | { readonly kind: 'screenshot-cut'; readonly heightPx: number };

/** The page changed its address while it was being saved. */
export class PageChangedError extends Error {
  override readonly name = 'PageChangedError';
  constructor(before: string, after: string) {
    super(`The page changed its address while it was being saved (${before} → ${after})`);
  }
}

/**
 * What: Reads title and address of the current page from the browser's
 *   navigation history.
 * Why: The address after redirects and the title as the reader saw it are
 *   part of the evidence.
 * Security/quality: The values come from the browser itself, not from a
 *   script inside the page. A page could replace functions such as
 *   JSON.stringify and so fake its own address; the navigation history cannot
 *   be changed that way. The answer is type-checked; anything unexpected is
 *   an error.
 */
async function readPageInfo(send: CdpSend): Promise<{ title: string; url: string }> {
  const history = (await send('Page.getNavigationHistory')) as {
    currentIndex?: unknown;
    entries?: Array<{ url?: unknown; title?: unknown }>;
  };
  const index = history?.currentIndex;
  const entry = typeof index === 'number' && Array.isArray(history.entries) ? history.entries[index] : undefined;
  if (entry === undefined || typeof entry.url !== 'string' || typeof entry.title !== 'string') {
    throw new Error('Could not read the page title and address');
  }
  return { title: entry.title, url: entry.url };
}

/**
 * What: Decodes base64 text into bytes.
 * Why: The protocol returns the PDF as base64.
 * Security/quality: Uses the standard atob function available in Node and
 *   browsers; invalid input throws instead of yielding corrupt bytes.
 */
function base64ToBytes(data: string): Uint8Array {
  const binary = atob(data);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/**
 * What: Captures the page that `send` is attached to.
 * Why: One sequence for every front end: read page info, switch to print
 *   media, print, switch back, add document information, hash.
 * Security/quality: Refuses pages that are not http or https (for example
 *   browser settings pages). The media reset runs in a finally block, so it
 *   also happens when printing fails. The hash is taken from the final bytes,
 *   after the document information was written.
 */
export async function capturePage(send: CdpSend, options: CaptureOptions): Promise<Capture> {
  const info = await readPageInfo(send);
  if (parseWebUrl(info.url) === undefined) throw new TypeError('Only http and https pages can be saved');
  const url = options.requestedUrl ?? info.url;
  // The address as shown in the evidence: without the user's IP address,
  // which some sites put into forwarding addresses (see clientaddress.ts).
  const shown = redactClientAddress(info.url);
  const retrievedAt = (options.now ?? (() => new Date()))();
  const offsetMinutes = localOffsetMinutes(retrievedAt);
  const tlp = options.tlp ?? DEFAULT_TLP;
  let page: PageRecord | undefined;
  let articleBody: string | undefined;
  let articleCleanedBlocks: number | undefined;
  let articleSections: readonly ArticleSection[] | undefined;
  let tdmMeta: TdmClaim | undefined;
  let visibleText = '';
  if (options.extractor !== undefined) {
    const extract = await extractPage(send, options.extractor, info.url);
    // Only the visible text is searched: link targets, image and tracking
    // addresses are not statements of the article (links are listed apart).
    const identifiers = findIdentifiers(extract.text);
    page = {
      ...extract.facts,
      ...(Object.keys(identifiers).length === 0 ? {} : { identifiers }),
      ...(extract.note === undefined ? {} : { note: extract.note }),
    };
    articleCleanedBlocks = extract.cleanedBlocks;
    // Every block gets a stable identifier so later summaries can point to
    // the exact passage (see sections.ts).
    if (extract.markdown !== undefined) {
      const withIds = await addSectionIds(extract.markdown);
      articleBody = withIds.markdown;
      articleSections = Object.freeze(withIds.sections);
    }
    tdmMeta = extract.tdmMeta;
    visibleText = extract.text;
  }
  // Screen-view files are made before the print view is switched on.
  const notes: CaptureNote[] = [];
  // Without the extractor only the title is looked at.
  if (looksLikeBotCheck(info.title, visibleText)) notes.push({ kind: 'bot-check' });
  if (shown.changed) notes.push({ kind: 'address-redacted' });
  let mhtml: Uint8Array | undefined;
  let screenshot: Uint8Array | undefined;
  if (options.mhtml === true) {
    try {
      mhtml = await captureMhtml(send);
    } catch (error) {
      notes.push({ kind: 'mhtml-failed', detail: (error as Error).message });
    }
  }
  if (options.screenshot === true) {
    try {
      const shot = await captureFullScreenshot(send);
      screenshot = shot.png;
      if (shot.cut) notes.push({ kind: 'screenshot-cut', heightPx: MAX_SCREENSHOT_HEIGHT });
    } catch (error) {
      notes.push({ kind: 'screenshot-failed', detail: (error as Error).message });
    }
  }
  const settings = buildPrintSettings({ url: shown.url, title: info.title, retrievedAt, offsetMinutes, locale: options.locale, tlp });

  let printed: unknown;
  await send('Emulation.setEmulatedMedia', { media: settings.media });
  try {
    printed = await send('Page.printToPDF', { ...settings.pdf });
  } finally {
    await send('Emulation.setEmulatedMedia', { media: '' }).catch(() => undefined);
  }
  const data = (printed as { data?: unknown } | undefined)?.data;
  if (typeof data !== 'string' || data === '') throw new Error('The browser returned no PDF');

  // The page must still be the one whose address and title were read at the
  // start; a page that navigates away (or rewrites its address) during the
  // capture would otherwise be saved under the wrong address.
  const after = await readPageInfo(send);
  if (after.url !== info.url) throw new PageChangedError(info.url, after.url);
  const docInfo = buildPdfDocumentInfo({ url: shown.url, title: info.title, retrievedAt, offsetMinutes });
  const rawPdf = base64ToBytes(data);
  const pdf = await toPdfA(rawPdf, docInfo, { part: 2, level: DEFAULT_LEVEL });
  return {
    pdf,
    pdfaLevel: DEFAULT_LEVEL,
    tlp,
    rawPdf,
    docInfo,
    sha256: await sha256Hex(pdf),
    suggestedName: filenameFromUrl(shown.url, info.title),
    baseName: baseNameFromUrl(shown.url, info.title),
    url,
    finalUrl: shown.url,
    ...(shown.changed ? { finalUrlRedacted: true } : {}),
    title: info.title,
    retrievedAt,
    offsetMinutes,
    ...(page === undefined ? {} : { page }),
    ...(articleBody === undefined ? {} : { articleBody }),
    ...(articleCleanedBlocks === undefined ? {} : { articleCleanedBlocks }),
    ...(articleSections === undefined ? {} : { articleSections }),
    ...(tdmMeta === undefined ? {} : { tdmMeta }),
    ...(mhtml === undefined ? {} : { mhtml }),
    ...(screenshot === undefined ? {} : { screenshot }),
    notes,
  };
}

/**
 * What: Builds the Markdown file of a capture, if an article was found.
 * Why: Shared by the command line and the extension, so both write the same.
 * Security/quality: See articleMarkdown; the TLP label and times are taken
 *   from the capture, like in the record.
 */
export function articleFileFor(capture: Capture, labels: { readonly topics?: readonly Topic[]; readonly tags?: readonly string[]; readonly tdm?: TdmEvidence } = {}): Uint8Array | undefined {
  if (capture.articleBody === undefined) return undefined;
  const text = articleMarkdown(
    {
      title: capture.title,
      url: capture.url,
      finalUrl: capture.finalUrl,
      retrievedAt: formatIsoWithOffset(capture.retrievedAt, capture.offsetMinutes),
      tlp: capture.tlp,
      facts: capture.page ?? {},
      ...(capture.articleCleanedBlocks === undefined ? {} : { cleanedBlocks: capture.articleCleanedBlocks }),
      ...(labels.topics === undefined || labels.topics.length === 0 ? {} : { topics: labels.topics }),
      ...(labels.tags === undefined || labels.tags.length === 0 ? {} : { tags: labels.tags }),
      ...(labels.tdm === undefined ? {} : { tdm: tdmLine(labels.tdm) }),
    },
    capture.articleBody,
  );
  return new TextEncoder().encode(text);
}

/**
 * What: Builds the evidence record for a capture once its folder and file
 *   names are final.
 * Why: Names are only known after the caller has resolved collisions; other
 *   files (Markdown, MHTML …) are added by the caller.
 * Security/quality: Delegates all validation to buildEvidenceRecord. The
 *   TLP label is taken from the capture, so the record can never differ from
 *   what is printed on the pages.
 */
export function evidenceForCapture(
  capture: Capture,
  options: {
    readonly id: string;
    readonly files: readonly EvidenceFile[];
    readonly source: CaptureSource;
    readonly adBlocking?: AdBlocking;
    readonly rating?: Rating;
    /** How the retrieval time was obtained (default: computer clock). */
    readonly clock?: ClockInfo;
    readonly privateViewCapture?: boolean;
    readonly reloadedForArchive?: boolean;
    readonly webArchive?: WebArchiveInfo;
    readonly network?: NetworkEvidence;
    readonly tdm?: TdmEvidence;
    readonly topics?: readonly Topic[];
    readonly tags?: readonly string[];
    readonly captureId?: string;
    readonly captureEffects?: readonly CaptureEffect[];
    readonly collector?: Collector;
  },
): EvidenceRecord {
  return buildEvidenceRecord({
    url: capture.url,
    finalUrl: capture.finalUrl,
    ...(capture.finalUrlRedacted === true ? { finalUrlRedacted: true } : {}),
    title: capture.title,
    retrievedAt: capture.retrievedAt,
    offsetMinutes: capture.offsetMinutes,
    tlp: capture.tlp,
    ...(capture.page === undefined ? {} : { page: capture.page }),
    // The section list belongs to the Markdown file; without that file it
    // would point to nothing.
    ...(capture.articleSections !== undefined && options.files.some((file) => file.role === 'article-markdown') ? { articleSections: capture.articleSections } : {}),
    ...options,
  });
}

/**
 * What: Rebuilds the capture's PDF as PDF/A-2 at another level.
 * Why: A validator may confirm level A, or only U or B; the claim inside
 *   the file must match what was confirmed.
 * Security/quality: Always starts from the browser's own bytes, so levels
 *   never stack on each other.
 */
export async function pdfaVariant(capture: Capture, level: PdfALevel): Promise<Uint8Array> {
  return toPdfA(capture.rawPdf, capture.docInfo, { part: 2, level });
}

/**
 * What: Builds the PDF/A-3 copy with embedded files (JSON record, article).
 * Why: One file that carries the evidence data inside it.
 * Security/quality: Same source bytes and metadata as the PDF/A-2 file.
 */
export async function pdfa3Copy(capture: Capture, level: PdfALevel, attachments: readonly PdfAttachment[]): Promise<Uint8Array> {
  return toPdfA(capture.rawPdf, capture.docInfo, { part: 3, level, attachments });
}
