/**
 * What: Names and describes an evidence folder: one folder per capture,
 *   "2026-12-12_103015_<name>__ptp", holding the PDF, the JSON record, other
 *   formats and a manifest that lists every file with its SHA-256 checksum.
 * Why: A capture now consists of several files that must stay together. The
 *   date in front sorts folders by time; the fixed "__ptp" ending marks
 *   folders made by this tool among any other folders. The manifest lets
 *   anyone check later that no file is missing or changed.
 * Security/quality: Names are built only from already cleaned parts; file
 *   entries are validated (plain names, real checksums, no duplicates).
 */
import { truncateUtf8 } from './filename.ts';
import type { PdfAStatus } from './evidence.ts';
import type { TlpLabel } from './marking.ts';
import { formatIsoWithOffset } from './time.ts';

/** Ending that marks folders made by this tool. */
export const BUNDLE_SUFFIX = '__ptp';
/** File name of the manifest inside each folder. */
export const MANIFEST_NAME = 'manifest.json';
/** Identifier and version of the manifest format. */
export const MANIFEST_SCHEMA = 'print-to-pdf/bundle';
export const MANIFEST_SCHEMA_VERSION = 1;
/** File in the output folder that lists all captures, one JSON object per line. */
export const INDEX_NAME = 'index.jsonl';

/**
 * What: Every role a file in an evidence folder can have, as written into
 *   manifest.json.
 * Why: Other tools (importers, exporters, archive modules) pick files by
 *   their role, not by their name, which comes from the page address. The
 *   list is therefore a fixed contract of manifest version 1: roles may be
 *   added, but never renamed or given another meaning.
 * Security/quality: The manifest schema lists exactly these values, and a
 *   test keeps the two in step, so a reader can rely on them.
 */
export const FILE_ROLES = [
  'evidence-pdf',
  'evidence-pdfa3',
  'evidence-json',
  'article-markdown',
  'mhtml',
  'screenshot',
  'wacz',
  'capture-log',
  'capture-report',
] as const;

/** What a file in the folder is. */
export type FileRole = (typeof FILE_ROLES)[number];

/** File ending and media type for each role. */
const ROLE_FILES: Readonly<Record<FileRole, { readonly ending: string; readonly mediaType: string }>> = {
  'evidence-pdf': { ending: '.pdf', mediaType: 'application/pdf' },
  'evidence-pdfa3': { ending: '.pdf', mediaType: 'application/pdf' },
  'evidence-json': { ending: '.json', mediaType: 'application/json' },
  'article-markdown': { ending: '.md', mediaType: 'text/markdown' },
  mhtml: { ending: '.mhtml', mediaType: 'multipart/related' },
  screenshot: { ending: '.png', mediaType: 'image/png' },
  wacz: { ending: '.wacz', mediaType: 'application/wacz' },
  // Always saved under the fixed name capture-log.json.
  'capture-log': { ending: '.json', mediaType: 'application/json' },
  // Always saved under the fixed name capture-report.md.
  'capture-report': { ending: '.md', mediaType: 'text/markdown' },
};

/** Longest name part kept in a folder name (bytes); leaves room for date, suffix and counter. */
const MAX_FOLDER_BASE_BYTES = 200;

/**
 * What: Builds the folder name for a capture.
 * Why: Local date and time first (sortable, no colons so it works on every
 *   file system), then the name from the address, then "__ptp". A counter
 *   " (n)" goes before the ending, so the marker always stays last.
 * Security/quality: `baseName` must already be a cleaned file name (see
 *   baseNameFromUrl); it is shortened by bytes so the whole name stays well
 *   below the usual 255-byte limit.
 */
export function bundleFolderName(baseName: string, date: Date, offsetMinutes: number, counter = 0): string {
  const iso = formatIsoWithOffset(date, offsetMinutes);
  const stamp = `${iso.slice(0, 10)}_${iso.slice(11, 13)}${iso.slice(14, 16)}${iso.slice(17, 19)}`;
  const base = truncateUtf8(baseName, MAX_FOLDER_BASE_BYTES);
  const count = counter > 0 ? ` (${counter})` : '';
  return `${stamp}_${base}${count}${BUNDLE_SUFFIX}`;
}

/**
 * What: Tells whether a folder name looks like one made by this tool.
 * Why: Used to find capture folders among other folders.
 * Security/quality: Checks date shape and ending; the manifest inside is the
 *   real proof and is read separately.
 */
export function isBundleFolderName(name: string): boolean {
  return /^\d{4}-\d{2}-\d{2}_\d{6}_.+__ptp$/u.test(name);
}

/**
 * What: Returns the file name for a role, for example "<name>.md"; PDFs
 *   carry their PDF/A level after an underscore: "<name>_pdfa2u.pdf",
 *   "<name>_pdfa3u.pdf".
 * Why: Files keep the readable name, so a file taken out of its folder still
 *   shows what it is, including which archive standard it claims. Names
 *   have only one dot (before the ending), because extra dots confuse some
 *   programs and file dialogs.
 * Security/quality: The ending comes from a fixed table; the level must be
 *   one of the known PDF/A levels.
 */
export function bundleFileName(baseName: string, role: FileRole, pdfaTarget?: string): string {
  if (role === 'evidence-pdf' || role === 'evidence-pdfa3') {
    const target = pdfaTarget ?? (role === 'evidence-pdf' ? '2u' : '3u');
    if (!/^[23][abu]$/u.test(target)) throw new TypeError('Unknown PDF/A level');
    return `${baseName}_pdfa${target}.pdf`;
  }
  return `${baseName}${ROLE_FILES[role].ending}`;
}

/** Media type of a role. */
export function mediaTypeOf(role: FileRole): string {
  return ROLE_FILES[role].mediaType;
}

/** One file listed in the manifest. */
export interface BundleFile {
  readonly path: string;
  readonly sha256: string;
  readonly sizeBytes: number;
  readonly mediaType: string;
  readonly role: FileRole;
  /** For PDF files: PDF/A claim and validation result. */
  readonly pdfa?: PdfAStatus;
}

/** The manifest of one folder. */
export interface Manifest {
  readonly schema: typeof MANIFEST_SCHEMA;
  readonly schemaVersion: typeof MANIFEST_SCHEMA_VERSION;
  readonly id: string;
  readonly createdAt: string;
  readonly tlp: TlpLabel;
  readonly files: readonly BundleFile[];
  /** Extension only: the folder holds the user's own view (double opt-in). */
  readonly privateViewCapture?: true;
  /** Fixed identifier of the capture (UUID), as in the record. */
  readonly captureId?: string;
  /**
   * Salted SHA-256 of the private record kept next to the folder (not part
   * of the folder): proves later that the private record existed unchanged
   * at the time of the time-stamp, without showing its content.
   */
  readonly privateRecord?: { readonly sha256: string };
}

/**
 * What: Checks one file entry.
 * Why: The manifest is the integrity list; a wrong entry would defeat it.
 * Security/quality: Plain names only (no folders, no "..", no control
 *   characters), lower-case SHA-256, whole non-negative sizes.
 */
export function validateBundleFile(file: BundleFile): BundleFile {
  if (file.path === '' || file.path === '.' || file.path === '..' || /[/\\\u0000-\u001f]/u.test(file.path)) {
    throw new TypeError(`Not a plain file name: ${file.path}`);
  }
  if (!/^[0-9a-f]{64}$/u.test(file.sha256)) throw new TypeError(`Bad SHA-256 for ${file.path}`);
  if (!Number.isSafeInteger(file.sizeBytes) || file.sizeBytes < 0) throw new TypeError(`Bad size for ${file.path}`);
  if (!(file.role in ROLE_FILES)) throw new TypeError(`Unknown role for ${file.path}`);
  return Object.freeze({ ...file });
}

/**
 * What: Builds the manifest of a folder.
 * Why: Written last, after all other files, so it covers all of them; an
 *   RFC 3161 time-stamp can later be taken over its exact bytes.
 * Security/quality: Rejects duplicate names and bad entries; the result is
 *   frozen.
 */
export function buildManifest(input: {
  readonly id: string;
  readonly createdAt: Date;
  readonly offsetMinutes: number;
  readonly tlp: TlpLabel;
  readonly files: readonly BundleFile[];
  readonly privateViewCapture?: boolean;
  readonly captureId?: string;
  readonly privateRecordSha256?: string;
}): Manifest {
  if (input.privateRecordSha256 !== undefined && !/^[0-9a-f]{64}$/u.test(input.privateRecordSha256)) throw new TypeError('Bad private record hash');
  if (!isBundleFolderName(input.id)) throw new TypeError('Bad folder name');
  const seen = new Set<string>();
  const files = input.files.map((file) => {
    const key = file.path.normalize('NFC').toLowerCase();
    if (seen.has(key)) throw new TypeError(`Duplicate file: ${file.path}`);
    seen.add(key);
    return validateBundleFile(file);
  });
  return Object.freeze({
    schema: MANIFEST_SCHEMA,
    schemaVersion: MANIFEST_SCHEMA_VERSION,
    id: input.id,
    ...(input.captureId === undefined ? {} : { captureId: input.captureId }),
    createdAt: formatIsoWithOffset(input.createdAt, input.offsetMinutes),
    tlp: input.tlp,
    files: Object.freeze(files),
    ...(input.privateViewCapture === true ? { privateViewCapture: true as const } : {}),
    ...(input.privateRecordSha256 === undefined ? {} : { privateRecord: Object.freeze({ sha256: input.privateRecordSha256 }) }),
  });
}

/**
 * What: Serialises a manifest as pretty-printed JSON with a final newline.
 * Why: Readable and stable; the exact bytes are what a time-stamp covers.
 * Security/quality: Plain JSON.stringify.
 */
export function manifestToJson(manifest: Manifest): string {
  return `${JSON.stringify(manifest, null, 2)}\n`;
}

/** Format name and version of each index.jsonl line (from 0.11 on). */
export const INDEX_SCHEMA = 'print-to-pdf/index-entry';
export const INDEX_SCHEMA_VERSION = 1;

/** One line of index.jsonl. */
export interface IndexEntry {
  readonly id: string;
  /** Fixed identifier of the capture (UUID); absent for captures before 0.11. */
  readonly captureId?: string;
  readonly retrievedAt: string;
  readonly url: string;
  readonly title: string;
  readonly tlp: TlpLabel;
  /** Time stated by the RFC 3161 time-stamp over manifest.json, if any. */
  readonly timestampedAt?: string;
  /**
   * How well "qualified" is backed for that time-stamp, if it was checked
   * (see manifest.tsr.json): "verified-by-trusted-list", "stated-by-authority",
   * "stated-by-user" or "no".
   */
  readonly timestampQualified?: string;
  /** Topics as "scheme:code" and tags, for finding captures by subject. */
  readonly topics?: readonly string[];
  readonly tags?: readonly string[];
}

/**
 * Name of the RFC 3161 time-stamp answer for the manifest. It sits next to
 * manifest.json and is not listed in it, because it is made from the
 * manifest's bytes after the manifest is finished.
 */
export const TIMESTAMP_NAME = 'manifest.tsr';

/**
 * Name of the qualification check of the time-stamp (JSON). Like the
 * time-stamp, it is made after the manifest and not listed in it.
 */
export const TIMESTAMP_CHECK_NAME = 'manifest.tsr.json';

/** Name used before version 0.4; still read when checking older captures. */
export const LEGACY_TIMESTAMP_NAME = 'manifest.json.tsr';

/** Extra stamps over the same manifest from further authorities: manifest.2.tsr … */
export const EXTRA_TIMESTAMP = /^manifest\.([2-9]|[1-9][0-9])\.tsr$/u;

/**
 * What: Name of the n-th time-stamp file (n from 2).
 * Why: Several authorities can stamp the same manifest; the first keeps the
 *   usual name, so older readers still find it.
 * Security/quality: Only small whole numbers, matching EXTRA_TIMESTAMP.
 */
export function extraTimestampName(n: number): string {
  if (!Number.isInteger(n) || n < 2 || n > 99) throw new RangeError('stamp number out of range');
  return `manifest.${n}.tsr`;
}

/**
 * What: Serialises one index line.
 * Why: One JSON object per line lets tools read many captures in one go.
 * Security/quality: JSON.stringify escapes line breaks inside titles, so a
 *   page title can never break the one-line-per-capture rule.
 */
export function indexLine(entry: IndexEntry): string {
  const stamp = entry.timestampedAt === undefined ? {} : { timestampedAt: entry.timestampedAt };
  const qualified = entry.timestampQualified === undefined ? {} : { timestampQualified: entry.timestampQualified };
  const topics = entry.topics === undefined || entry.topics.length === 0 ? {} : { topics: entry.topics };
  const tags = entry.tags === undefined || entry.tags.length === 0 ? {} : { tags: entry.tags };
  const captureId = entry.captureId === undefined ? {} : { captureId: entry.captureId };
  return `${JSON.stringify({ schema: INDEX_SCHEMA, schemaVersion: INDEX_SCHEMA_VERSION, id: entry.id, ...captureId, retrievedAt: entry.retrievedAt, url: entry.url, title: entry.title, tlp: entry.tlp, ...stamp, ...qualified, ...topics, ...tags })}\n`;
}
