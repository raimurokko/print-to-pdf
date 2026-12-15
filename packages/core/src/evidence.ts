/**
 * What: Builds the machine-readable evidence record (JSON sidecar) and the
 *   values for the PDF document information (Title, Subject, CreationDate).
 * Why: The PDFs serve as evidence for collected articles that are later
 *   condensed into overviews by software. Each PDF therefore carries a fixed,
 *   versioned record of what was saved, from where, when, and with which
 *   checksum.
 * Security/quality: All inputs are validated; URLs are restricted to http and
 *   https and stripped of login data; the checksum must be a real SHA-256
 *   value. Records are frozen after creation.
 */

import type { PageFacts } from './extract.ts';
import type { Identifiers } from './identifiers.ts';
import type { NetworkEvidence } from './network.ts';
import type { TdmEvidence } from './tdm.ts';
import { uniqueTags, uniqueTopics, type Topic } from './classification.ts';
import { FILE_ROLES, mediaTypeOf, validateBundleFile, type FileRole } from './bundle.ts';
import { buildMarking, type Marking, type Rating, type TlpLabel } from './marking.ts';
import { cleanText, parseWebUrl, redactUrl } from './text.ts';
import { formatIsoWithOffset, formatPdfDate } from './time.ts';
import { TOOL_NAME, TOOL_VERSION } from './version.ts';
import { MAX_LISTED_SECTIONS, SECTION_ID, SECTION_KINDS, type ArticleSection } from './sections.ts';

/** Identifier of the record format; changes only with a new schema version. */
export const EVIDENCE_SCHEMA = 'print-to-pdf/evidence';
/** Version of the record format; raise on any incompatible change. */
export const EVIDENCE_SCHEMA_VERSION = 2;

/** Which front end captured the page. */
export type CaptureSource = 'cli' | 'extension';

/**
 * How advertising was filtered before printing:
 * - "off": not filtered (the page as the site delivered it),
 * - "filter-lists": requests to ad and tracking servers were blocked and
 *   matching elements hidden, using the named filter lists,
 * - "browser": printed as shown in the user's own browser, including any
 *   blocker the user has installed there,
 * - "unavailable": filtering was wanted but the lists could not be loaded.
 */
export type AdBlocking =
  | { readonly mode: 'off' }
  | { readonly mode: 'browser' }
  | { readonly mode: 'unavailable'; readonly reason: string }
  | {
      readonly mode: 'filter-lists';
      readonly lists: readonly string[];
      readonly listsFetchedAt: string;
      readonly blockedRequests: number;
      readonly hiddenElements: boolean;
    };

/**
 * How the retrieval time was obtained: "system" is the computer clock only;
 * "ntp" and "nts" name a reference time server (nts = authenticated).
 */
export interface ClockInfo {
  readonly method: 'system' | 'ntp' | 'nts';
  readonly server?: string;
  /** Computer clock minus reference time, in milliseconds. */
  readonly offsetMs?: number;
  readonly roundTripMs?: number;
  readonly note?: string;
}

/** A file of the capture, as listed in the record. */
export interface EvidenceFile {
  readonly role: Exclude<FileRole, 'evidence-json' | 'evidence-pdfa3'>;
  readonly fileName: string;
  readonly sha256: string;
  /**
   * SHA-1 of the file, as a lookup key only (some archives and forensic
   * tools index files by SHA-1). Integrity rests on SHA-256 and the
   * time-stamp, never on this value.
   */
  readonly sha1?: string;
  readonly sizeBytes: number;
  /** True if made by our own processing (e.g. Markdown), not by the browser. */
  readonly derived?: boolean;
  /** PDF/A level claimed in the file and whether a validator confirmed it. */
  readonly pdfa?: PdfAStatus;
}

/**
 * Whether a file holds the original (what the server sent) or something
 * derived from it (a rendering or an extraction), and how it was made.
 * The Berkeley Protocol asks to keep originals and to document every change
 * that capturing causes.
 */
export const FILE_ORIGINS: Readonly<Record<EvidenceFile['role'], { readonly origin: 'original' | 'derived'; readonly method: string }>> = Object.freeze({
  wacz: { origin: 'original', method: 'Network responses as received by the browser (WARC records in a WACZ package)' },
  'evidence-pdf': { origin: 'derived', method: "Browser print rendering (the page's print style, no backgrounds, header and footer added), completed as PDF/A" },
  mhtml: { origin: 'derived', method: 'Browser serialisation of the loaded page (MHTML)' },
  screenshot: { origin: 'derived', method: 'Browser rendering of the whole page as an image' },
  'article-markdown': { origin: 'derived', method: 'Text extraction from a copy of the page (Readability, Markdown, cleaning rules)' },
  'capture-log': { origin: 'derived', method: 'Log written by the tool' },
  'capture-report': { origin: 'derived', method: 'Report written by the tool from the record and the log' },
});

/** A change to what is shown or saved, caused by capturing itself. */
export interface CaptureEffect {
  readonly effect:
    | 'print-style'
    | 'no-backgrounds'
    | 'header-footer-added'
    | 'pdfa-metadata-added'
    | 'ad-requests-blocked'
    | 'ad-boxes-hidden'
    | 'scrolled-for-lazy-content'
    | 'address-redacted'
    | 'network-values-redacted'
    | 'user-view'
    | 'reloaded-for-archive'
    | 'no-original-kept'
    | 'credentials-removed';
  readonly detail?: string;
}

/** What the person capturing chose to state about themselves (no real names). */
export interface Collector {
  /** Pseudonym or team code of the person capturing. */
  readonly pseudonym?: string;
  /** Description of a virtual identity used, e.g. "research account without real name". */
  readonly persona?: string;
}

/**
 * Whether the original of the page (the server's own responses) is kept,
 * and whether the renderings come from the same page load as that original.
 */
export type OriginalNote =
  | { readonly kept: true; readonly role: 'wacz'; readonly sameLoad: boolean }
  | { readonly kept: false; readonly reason: string };

/** Kinds of assessment made by others (tools or people), never by the page itself. */
export const ASSESSMENT_KINDS = ['c2pa', 'ai-detector', 'fact-check', 'other'] as const;

/**
 * An assessment of a file by a third party, e.g. a C2PA check or an AI
 * detector. Kept apart from what the page states (`page`) and from the
 * user's own marking, because it is neither.
 */
export interface Assessment {
  readonly kind: (typeof ASSESSMENT_KINDS)[number];
  /** Tool or service with its version, or "person". */
  readonly tool: string;
  /** Role of the file the assessment is about. */
  readonly subject: FileRole;
  /** Short result as reported, e.g. "valid manifest, signer: Example News". */
  readonly result: string;
  /** When the assessment was made (ISO 8601). */
  readonly at: string;
  readonly by: 'tool' | 'human';
}

/** PDF/A claim of a file and the validation result. */
export interface PdfAStatus {
  readonly target: '2a' | '2u' | '2b' | '3a' | '3u' | '3b';
  readonly validated: boolean;
  /** Validator name and version, e.g. "veraPDF 1.30.4". */
  readonly validator?: string;
  readonly result?: 'pass' | 'fail';
}

/** Input for buildEvidenceRecord. */
export interface EvidenceInput {
  /** Folder name of the capture. */
  readonly id: string;
  /** URL that was requested; untrusted. */
  readonly url: string;
  /** URL after redirects; defaults to `url`. */
  readonly finalUrl?: string;
  /** Page title; untrusted. */
  readonly title?: string;
  readonly retrievedAt: Date;
  /** UTC offset in minutes; defaults to the machine's offset at that time. */
  readonly offsetMinutes?: number;
  /** How the time was obtained; defaults to the computer clock. */
  readonly clock?: ClockInfo;
  /** Files of the capture, without the record itself. */
  readonly files: readonly EvidenceFile[];
  readonly source: CaptureSource;
  /** How advertising was filtered; omitted if unknown. */
  readonly adBlocking?: AdBlocking;
  readonly tlp?: TlpLabel;
  readonly rating?: Rating;
  /** What the page states about itself, read from the page; untrusted. */
  readonly page?: PageRecord;
  /** True if the user's IP address was removed from finalUrl. */
  readonly finalUrlRedacted?: boolean;
  /**
   * Extension only: true if MHTML or a screenshot of the user's own view
   * (signed in, with personal data) was saved after the double opt-in.
   */
  readonly privateViewCapture?: boolean;
  /**
   * Extension only: true if the page was loaded again so that a web archive
   * (WACZ) could record it; the saved files show that second load.
   */
  readonly reloadedForArchive?: boolean;
  /** What happened while recording the web archive, if one was saved. */
  readonly webArchive?: WebArchiveInfo;
  /** Redirects, server address, headers, TLS and DNS of the main page. */
  readonly network?: NetworkEvidence;
  /** Machine-readable reservations of text and data mining (see tdm.ts). */
  readonly tdm?: TdmEvidence;
  /** Topics from named schemes (see classification.ts), given by the user. */
  readonly topics?: readonly Topic[];
  /** Free tags of the user or team. */
  readonly tags?: readonly string[];
  /** Fixed identifier of this capture (UUID); stays when the folder is renamed. */
  readonly captureId?: string;
  /** Changes caused by capturing (see CaptureEffect). */
  readonly captureEffects?: readonly CaptureEffect[];
  /** Pseudonym and persona of the person capturing, if given. */
  readonly collector?: Collector;
  /** Section identifiers of the article Markdown (see sections.ts). */
  readonly articleSections?: readonly ArticleSection[];
  /** Assessments by third parties (C2PA, AI detectors …), if any. */
  readonly assessments?: readonly Assessment[];
}

/** Facts about a recorded web archive (WACZ). */
export interface WebArchiveInfo {
  /** Answers recorded. */
  readonly answers: number;
  /** Answers left out (too large, or no content available). */
  readonly skippedAnswers: number;
  /** True if sign-in headers and request bodies were removed (user's own view). */
  readonly credentialsRemoved: boolean;
  /** Records whose address had secret values replaced. */
  readonly redactedAddresses: number;
  /**
   * Set if the WACZ carries an anonymous signature (WACZ Signing and
   * Verification 0.1.0): the SHA-256 of the public key (SPKI), so readers can
   * compare it with a key the team has published.
   */
  readonly signedWith?: { readonly publicKeySha256: string; readonly standard: string };
}

/** Facts the page states about itself, plus identifiers and a note. */
export type PageRecord = PageFacts & {
  readonly identifiers?: Identifiers;
  /** Why something could not be read, if so. */
  readonly note?: string;
};

/** The JSON record written into each capture folder. */
export interface EvidenceRecord {
  readonly schema: typeof EVIDENCE_SCHEMA;
  readonly schemaVersion: typeof EVIDENCE_SCHEMA_VERSION;
  readonly id: string;
  /** Fixed identifier of the capture (UUID), also in manifest, log, index and custody chain. */
  readonly captureId: string;
  /** What was captured: a web page (posts and media come later). */
  readonly kind: 'page';
  readonly url: string;
  readonly finalUrl: string;
  readonly redirected: boolean;
  readonly title: string;
  readonly retrieval: {
    readonly retrievedAt: string;
    readonly clock: ClockInfo;
  };
  readonly page?: PageRecord;
  readonly files: readonly (EvidenceFile & { readonly mediaType: string; readonly origin: 'original' | 'derived'; readonly method: string })[];
  readonly print: {
    readonly media: 'print';
    readonly printBackground: false;
    readonly paper: 'A4';
  };
  readonly marking: Marking;
  readonly tool: {
    readonly name: string;
    readonly version: string;
    readonly source: CaptureSource;
  };
  readonly adBlocking?: AdBlocking;
  /**
   * True if the user's own IP address was removed from finalUrl (some
   * forwarding addresses contain it); the web archive, if any, keeps the
   * original.
   */
  readonly finalUrlRedacted?: boolean;
  readonly privateViewCapture?: boolean;
  readonly reloadedForArchive?: boolean;
  readonly webArchive?: WebArchiveInfo;
  readonly network?: NetworkEvidence;
  readonly tdm?: TdmEvidence;
  readonly topics?: readonly Topic[];
  readonly tags?: readonly string[];
  readonly captureEffects?: readonly CaptureEffect[];
  readonly collector?: Collector;
  /** Whether the server's original responses are kept (see OriginalNote). */
  readonly original: OriginalNote;
  /** Sections of the article Markdown, so passages can be cited by identifier. */
  readonly article?: { readonly sections: readonly ArticleSection[] };
  readonly assessments?: readonly Assessment[];
}

/**
 * What: Lists the changes capturing made, from what is known after a
 *   capture.
 * Why: The Berkeley Protocol asks to document every change the collection
 *   causes; readers must know that the PDF is a print rendering, that ads
 *   were blocked, and what was blacked out.
 * Security/quality: Pure; only facts the tool itself knows.
 */
export function captureEffectsFor(facts: {
  readonly source: CaptureSource;
  readonly adBlocking?: AdBlocking;
  readonly finalUrlRedacted?: boolean;
  readonly networkRedactions?: number;
  readonly scrolled?: boolean;
  readonly reloadedForArchive?: boolean;
}): CaptureEffect[] {
  const out: CaptureEffect[] = [
    { effect: 'print-style', detail: "The PDF shows the page's print view (print style sheet), not the screen view." },
    { effect: 'no-backgrounds', detail: 'Background colours and images are not printed.' },
    { effect: 'header-footer-added', detail: 'Title, address, time and page numbers are added by the tool in header and footer.' },
    { effect: 'pdfa-metadata-added', detail: 'The PDF is completed as PDF/A (metadata, colour profile); the page content is not changed.' },
  ];
  const ads = facts.adBlocking;
  if (ads?.mode === 'filter-lists') {
    out.push({ effect: 'ad-requests-blocked', detail: `${ads.blockedRequests} requests to ad and tracker services were blocked.` });
    if (ads.hiddenElements === true) out.push({ effect: 'ad-boxes-hidden', detail: 'Remaining ad spaces were hidden by a style sheet.' });
  }
  if (facts.scrolled === true) out.push({ effect: 'scrolled-for-lazy-content', detail: 'The page was scrolled to the end so that late-loading content appears.' });
  if (facts.source === 'extension') out.push({ effect: 'user-view', detail: "The page is saved as loaded in the user's own browser (sign-in, consent and ad settings of that browser)." });
  if (facts.reloadedForArchive === true) out.push({ effect: 'reloaded-for-archive', detail: 'The page was loaded again to record the web archive.' });
  if (facts.finalUrlRedacted === true) out.push({ effect: 'address-redacted', detail: "The user's IP address in the page address was replaced by REDACTED-IP." });
  if ((facts.networkRedactions ?? 0) > 0) out.push({ effect: 'network-values-redacted', detail: `${facts.networkRedactions} values in the network facts were blacked out (cookies, client addresses, private server addresses).` });
  return out;
}

/**
 * What: States whether the original is kept and adds the matching effects.
 * Why: Without a web archive only renderings exist; readers must see that
 *   at once. A web archive of the user's own view has sign-in headers and
 *   form data removed, so it is not a complete raw original either.
 * Security/quality: Pure; derived only from the files and facts the record
 *   itself lists, so it cannot contradict them.
 */
function originalOf(hasWacz: boolean, reloadedForArchive: boolean, credentialsRemoved: boolean): { original: OriginalNote; effects: CaptureEffect[] } {
  const effects: CaptureEffect[] = [];
  if (!hasWacz) {
    effects.push({ effect: 'no-original-kept', detail: "No web archive (WACZ) was saved: the server's original responses are not kept, only renderings of the page." });
    return { original: Object.freeze({ kept: false, reason: 'No web archive (WACZ) was saved.' }), effects };
  }
  if (credentialsRemoved) effects.push({ effect: 'credentials-removed', detail: 'Sign-in headers and form data were removed from the web archive; it is not a complete raw original.' });
  return { original: Object.freeze({ kept: true, role: 'wacz', sameLoad: !reloadedForArchive }), effects };
}

/**
 * What: Checks and copies third-party assessments.
 * Why: They go into shared files and are read by other programs; each must
 *   say what was assessed, by whom and when.
 * Security/quality: Fixed kinds and roles only; free text is cleaned and
 *   cut; the time must be an ISO 8601 date; at most 50 entries.
 */
function freezeAssessments(list: readonly Assessment[]): readonly Assessment[] {
  if (list.length > 50) throw new TypeError('At most 50 assessments');
  return Object.freeze(
    list.map((item) => {
      if (!(ASSESSMENT_KINDS as readonly string[]).includes(item.kind)) throw new TypeError('Unknown assessment kind');
      if (!(FILE_ROLES as readonly string[]).includes(item.subject)) throw new TypeError('Unknown assessment subject');
      if (item.by !== 'tool' && item.by !== 'human') throw new TypeError('Assessment "by" must be tool or human');
      if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/u.test(item.at) || Number.isNaN(Date.parse(item.at))) throw new TypeError('Assessment time must be ISO 8601');
      const tool = cleanText(item.tool).slice(0, 100);
      const result = cleanText(item.result).slice(0, 500);
      if (tool === '' || result === '') throw new TypeError('Assessment needs tool and result');
      return Object.freeze({ kind: item.kind, tool, subject: item.subject, result, at: item.at, by: item.by });
    }),
  );
}

/**
 * What: Checks the section list of the article text.
 * Why: Identifiers are cited later; a malformed list would make citations
 *   point nowhere.
 * Security/quality: Identifier form, checksum form and uniqueness are
 *   checked.
 */
function freezeSections(list: readonly ArticleSection[]): readonly ArticleSection[] {
  if (list.length > MAX_LISTED_SECTIONS) throw new TypeError('Too many article sections');
  const ids = new Set<string>();
  return Object.freeze(
    list.map((section) => {
      const levelOk = section.level === undefined ? section.kind !== 'heading' : section.kind === 'heading' && Number.isInteger(section.level) && section.level >= 1 && section.level <= 6;
      if (!SECTION_ID.test(section.id) || !/^[0-9a-f]{64}$/u.test(section.sha256) || ids.has(section.id) || !(SECTION_KINDS as readonly string[]).includes(section.kind) || !levelOk) throw new TypeError('Malformed article section');
      ids.add(section.id);
      // Only the known fields are copied, so the record always fits its schema.
      return Object.freeze({ id: section.id, kind: section.kind, ...(section.level === undefined ? {} : { level: section.level }), sha256: section.sha256 });
    }),
  );
}

/** A capture identifier: a UUID in its usual text form. */
export const CAPTURE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;

/**
 * What: Checks pseudonym and persona and returns the record part.
 * Why: Both are free text from the user; they go into shared files.
 * Security/quality: Cleaned of control and bidi characters, at most 100
 *   characters; empty values are left out.
 */
function collectorOf(collector: Collector | undefined): { collector: Collector } | undefined {
  if (collector === undefined) return undefined;
  const pseudonym = collector.pseudonym === undefined ? '' : cleanText(collector.pseudonym).slice(0, 100);
  const persona = collector.persona === undefined ? '' : cleanText(collector.persona).slice(0, 100);
  if (pseudonym === '' && persona === '') return undefined;
  return { collector: Object.freeze({ ...(pseudonym === '' ? {} : { pseudonym }), ...(persona === '' ? {} : { persona }) }) };
}

/** Values for the PDF document information dictionary. */
export interface PdfDocumentInfo {
  readonly title: string;
  /** The page URL, so the source travels inside the PDF itself. */
  readonly subject: string;
  readonly keywords: readonly string[];
  readonly creator: string;
  readonly creationDate: Date;
  /** CreationDate in PDF date format, for writers that take a string. */
  readonly creationDatePdf: string;
}

/**
 * What: Parses and redacts a URL, or throws.
 * Why: Records must only describe web pages and must not store passwords.
 * Security/quality: Rejects other schemes with a clear error.
 */
function requireWebUrl(value: string, field: string): string {
  const url = parseWebUrl(value);
  if (url === undefined) throw new TypeError(`${field} must be an http or https URL`);
  return redactUrl(url);
}

/**
 * What: Formats the retrieval time, with or without an explicit offset.
 * Why: Keeps the optional-offset handling in one place.
 * Security/quality: Delegates validation to the time module.
 */
function isoTime(date: Date, offsetMinutes: number | undefined): string {
  return offsetMinutes === undefined ? formatIsoWithOffset(date) : formatIsoWithOffset(date, offsetMinutes);
}

/**
 * What: Validates and copies the ad-filtering note of a record.
 * Why: The note tells a later reader whether the PDF shows the page as
 *   delivered or with advertising removed; it must be exact.
 * Security/quality: Rejects unknown modes and impossible counts; copies the
 *   list names so callers cannot change the record afterwards.
 */
function freezeAdBlocking(value: AdBlocking): AdBlocking {
  switch (value.mode) {
    case 'off':
    case 'browser':
      return Object.freeze({ mode: value.mode });
    case 'unavailable':
      return Object.freeze({ mode: 'unavailable', reason: cleanText(value.reason) });
    case 'filter-lists':
      if (!Number.isSafeInteger(value.blockedRequests) || value.blockedRequests < 0) {
        throw new TypeError('blockedRequests must be a non-negative integer');
      }
      return Object.freeze({
        mode: 'filter-lists',
        lists: Object.freeze([...value.lists]),
        listsFetchedAt: value.listsFetchedAt,
        blockedRequests: value.blockedRequests,
        hiddenElements: value.hiddenElements,
      });
    default:
      throw new TypeError('Unknown adBlocking mode');
  }
}

/**
 * What: Checks and copies a PDF/A status.
 * Why: A record must never claim a validation that did not happen.
 * Security/quality: "result" is only allowed together with validated: true.
 */
function freezePdfA(value: PdfAStatus): PdfAStatus {
  if (!/^[23][abu]$/u.test(value.target)) throw new TypeError('Unknown PDF/A target');
  if (!value.validated && value.result !== undefined) throw new TypeError('A result needs a validation');
  return Object.freeze({ ...value });
}

/**
 * What: Checks a SHA-1 value and returns it in lower case.
 * Why: The value is copied into exports that look files up by SHA-1; a
 *   wrong length or stray character would make the lookup fail silently.
 * Security/quality: Only 40 hexadecimal digits pass. SHA-1 is broken for
 *   collisions, so it is kept as a lookup key next to SHA-256, never instead.
 */
function requireSha1(value: string): string {
  const lower = value.toLowerCase();
  if (!/^[0-9a-f]{40}$/u.test(lower)) throw new TypeError('sha1 must be 40 hexadecimal digits');
  return lower;
}

/**
 * What: Builds and validates the evidence record for one capture.
 * Why: One fixed structure lets later tools rely on field names and formats.
 * Security/quality: Rejects non-web URLs, malformed checksums, bad sizes,
 *   file names with path parts and a record without its main PDF. Checksums
 *   are stored in lower case so records compare reliably. All page text is
 *   marked as untrusted external content.
 */
export function buildEvidenceRecord(input: EvidenceInput): EvidenceRecord {
  const url = requireWebUrl(input.url, 'url');
  const finalUrl = requireWebUrl(input.finalUrl ?? input.url, 'finalUrl');
  const files = input.files.map((file) => {
    const checked = validateBundleFile({
      path: file.fileName,
      sha256: file.sha256.toLowerCase(),
      sizeBytes: file.sizeBytes,
      mediaType: mediaTypeOf(file.role),
      role: file.role,
    });
    return Object.freeze({
      role: file.role,
      fileName: checked.path,
      sha256: checked.sha256,
      ...(file.sha1 === undefined ? {} : { sha1: requireSha1(file.sha1) }),
      sizeBytes: checked.sizeBytes,
      mediaType: checked.mediaType,
      ...(file.derived === undefined ? {} : { derived: file.derived }),
      origin: FILE_ORIGINS[file.role].origin,
      method: FILE_ORIGINS[file.role].method,
      ...(file.pdfa === undefined ? {} : { pdfa: freezePdfA(file.pdfa) }),
    });
  });
  const captureId = input.captureId ?? globalThis.crypto.randomUUID();
  if (!CAPTURE_ID.test(captureId)) throw new TypeError('captureId must be a UUID');
  if (!files.some((file) => file.role === 'evidence-pdf')) throw new TypeError('The record needs the evidence PDF');
  const { original, effects: originalEffects } = originalOf(files.some((file) => file.role === 'wacz'), input.reloadedForArchive === true, input.webArchive?.credentialsRemoved === true);
  const captureEffects = [...(input.captureEffects ?? []), ...originalEffects];
  const record: EvidenceRecord = {
    schema: EVIDENCE_SCHEMA,
    schemaVersion: EVIDENCE_SCHEMA_VERSION,
    id: input.id,
    captureId,
    kind: 'page',
    url,
    finalUrl,
    redirected: url !== finalUrl,
    title: cleanText(input.title ?? ''),
    retrieval: Object.freeze({
      retrievedAt: isoTime(input.retrievedAt, input.offsetMinutes),
      clock: Object.freeze({ ...(input.clock ?? { method: 'system' as const }) }),
    }),
    ...(input.page === undefined ? {} : { page: Object.freeze({ ...input.page }) }),
    files: Object.freeze(files),
    print: Object.freeze({ media: 'print', printBackground: false, paper: 'A4' }),
    marking: buildMarking({
      ...(input.tlp === undefined ? {} : { tlp: input.tlp }),
      ...(input.rating === undefined ? {} : { rating: input.rating }),
    }),
    tool: Object.freeze({ name: TOOL_NAME, version: TOOL_VERSION, source: input.source }),
    ...(input.adBlocking === undefined ? {} : { adBlocking: freezeAdBlocking(input.adBlocking) }),
    ...(input.finalUrlRedacted === true ? { finalUrlRedacted: true } : {}),
    ...(input.privateViewCapture === true ? { privateViewCapture: true } : {}),
    ...(input.reloadedForArchive === true ? { reloadedForArchive: true } : {}),
    ...(input.webArchive === undefined ? {} : { webArchive: Object.freeze({ ...input.webArchive }) }),
    ...(input.network === undefined ? {} : { network: input.network }),
    ...(input.tdm === undefined ? {} : { tdm: Object.freeze({ ...input.tdm }) }),
    // Topics and tags are the user's assessment, kept apart from what the
    // page states; duplicates are dropped and the number is capped.
    ...(input.topics === undefined || input.topics.length === 0 ? {} : { topics: uniqueTopics(input.topics) }),
    ...(input.tags === undefined || input.tags.length === 0 ? {} : { tags: uniqueTags(input.tags) }),
    ...(captureEffects.length === 0 ? {} : { captureEffects: Object.freeze(captureEffects) }),
    ...(collectorOf(input.collector) ?? {}),
    original,
    ...(input.articleSections === undefined || input.articleSections.length === 0 ? {} : { article: Object.freeze({ sections: freezeSections(input.articleSections) }) }),
    ...(input.assessments === undefined || input.assessments.length === 0 ? {} : { assessments: freezeAssessments(input.assessments) }),
  };
  return Object.freeze(record);
}

/**
 * What: Serialises a record as pretty-printed JSON with a final newline.
 * Why: Stable, diff-friendly text that both people and programs can read.
 * Security/quality: Plain JSON.stringify; no custom serialisation hooks.
 */
export function evidenceToJson(record: EvidenceRecord): string {
  return `${JSON.stringify(record, null, 2)}\n`;
}

/**
 * What: Returns the values to write into the PDF's document information.
 * Why: The source URL and time then travel inside the PDF even if the JSON
 *   sidecar is lost. Subject holds the final URL, the page actually printed.
 * Security/quality: Same URL rules as the record; title is cleaned of
 *   invisible and bidi characters.
 */
export function buildPdfDocumentInfo(input: {
  readonly url: string;
  readonly title?: string;
  readonly retrievedAt: Date;
  readonly offsetMinutes?: number;
}): PdfDocumentInfo {
  const url = requireWebUrl(input.url, 'url');
  const pdfDate =
    input.offsetMinutes === undefined
      ? formatPdfDate(input.retrievedAt)
      : formatPdfDate(input.retrievedAt, input.offsetMinutes);
  return Object.freeze({
    title: cleanText(input.title ?? ''),
    subject: url,
    keywords: Object.freeze([url, isoTime(input.retrievedAt, input.offsetMinutes)]),
    creator: `${TOOL_NAME} ${TOOL_VERSION}`,
    creationDate: new Date(input.retrievedAt.getTime()),
    creationDatePdf: pdfDate,
  });
}

/**
 * What: Computes the SHA-256 checksum of bytes as lower-case hexadecimal text.
 * Why: The checksum proves later that a PDF has not changed since capture.
 * Security/quality: Uses the standard Web Crypto API, available in Node and in
 *   browser extensions, so no extra dependency is needed. The input is copied
 *   into a fresh buffer, which also accepts Node buffers and views on shared
 *   memory.
 */
export async function sha256Hex(data: Uint8Array): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', new Uint8Array(data));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * What: Computes the SHA-1 checksum of bytes as lower-case hexadecimal text.
 * Why: Some archives and investigation platforms identify documents by
 *   SHA-1. Hashing at capture time is cheap; adding it later would mean
 *   reading every archived file again.
 * Security/quality: SHA-1 is no longer collision resistant, so the value is
 *   only a lookup key; the record's integrity rests on SHA-256 and the
 *   time-stamp. Uses Web Crypto like sha256Hex, no extra dependency.
 */
export async function sha1Hex(data: Uint8Array): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-1', new Uint8Array(data));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
