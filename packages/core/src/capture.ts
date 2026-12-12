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

import { toPdfA, type PdfALevel, type PdfAttachment } from './pdf-metadata.ts';
import {
  buildEvidenceRecord, buildPdfDocumentInfo, sha256Hex, type AdBlocking, type CaptureSource, type ClockInfo, type PageRecord, type EvidenceFile, type EvidenceRecord,
  type PdfDocumentInfo,
} from './evidence.ts';
import { DEFAULT_TLP, type Rating, type TlpLabel } from './marking.ts';
import { baseNameFromUrl, filenameFromUrl } from './filename.ts';
import type { Locale } from './messages.ts';
import { buildPrintSettings } from './print-options.ts';
import { parseWebUrl } from './text.ts';
import { formatIsoWithOffset, localOffsetMinutes } from './time.ts';
import { articleMarkdown, extractPage } from './extract.ts';
import { findIdentifiers } from './identifiers.ts';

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
  readonly title: string;
  readonly retrievedAt: Date;
  readonly offsetMinutes: number;
  /** Page facts, identifiers and a note, if the page was read. */
  readonly page?: PageRecord;
  /** Article text as Markdown (without front matter), if found. */
  readonly articleBody?: string;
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
  const retrievedAt = (options.now ?? (() => new Date()))();
  const offsetMinutes = localOffsetMinutes(retrievedAt);
  const tlp = options.tlp ?? DEFAULT_TLP;
  let page: PageRecord | undefined;
  let articleBody: string | undefined;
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
    articleBody = extract.markdown;
  }
  const settings = buildPrintSettings({ url: info.url, title: info.title, retrievedAt, offsetMinutes, locale: options.locale, tlp });

  let printed: unknown;
  await send('Emulation.setEmulatedMedia', { media: settings.media });
  try {
    printed = await send('Page.printToPDF', { ...settings.pdf });
  } finally {
    await send('Emulation.setEmulatedMedia', { media: '' }).catch(() => undefined);
  }
  const data = (printed as { data?: unknown } | undefined)?.data;
  if (typeof data !== 'string' || data === '') throw new Error('The browser returned no PDF');

  const docInfo = buildPdfDocumentInfo({ url: info.url, title: info.title, retrievedAt, offsetMinutes });
  const rawPdf = base64ToBytes(data);
  const pdf = await toPdfA(rawPdf, docInfo, { part: 2, level: DEFAULT_LEVEL });
  return {
    pdf,
    pdfaLevel: DEFAULT_LEVEL,
    tlp,
    rawPdf,
    docInfo,
    sha256: await sha256Hex(pdf),
    suggestedName: filenameFromUrl(info.url, info.title),
    baseName: baseNameFromUrl(info.url, info.title),
    url,
    finalUrl: info.url,
    title: info.title,
    retrievedAt,
    offsetMinutes,
    ...(page === undefined ? {} : { page }),
    ...(articleBody === undefined ? {} : { articleBody }),
  };
}

/**
 * What: Builds the Markdown file of a capture, if an article was found.
 * Why: Shared by the command line and the extension, so both write the same.
 * Security/quality: See articleMarkdown; the TLP label and times are taken
 *   from the capture, like in the record.
 */
export function articleFileFor(capture: Capture): Uint8Array | undefined {
  if (capture.articleBody === undefined) return undefined;
  const text = articleMarkdown(
    {
      title: capture.title,
      url: capture.url,
      finalUrl: capture.finalUrl,
      retrievedAt: formatIsoWithOffset(capture.retrievedAt, capture.offsetMinutes),
      tlp: capture.tlp,
      facts: capture.page ?? {},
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
  },
): EvidenceRecord {
  return buildEvidenceRecord({
    url: capture.url,
    finalUrl: capture.finalUrl,
    title: capture.title,
    retrievedAt: capture.retrievedAt,
    offsetMinutes: capture.offsetMinutes,
    tlp: capture.tlp,
    ...(capture.page === undefined ? {} : { page: capture.page }),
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
