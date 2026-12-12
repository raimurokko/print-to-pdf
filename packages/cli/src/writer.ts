/**
 * What: Writes one capture as a folder ("2026-12-12_103015_<name>__ptp")
 *   holding the PDF, the JSON record and a manifest, and keeps the list of
 *   all captures (index.jsonl) in the output folder up to date.
 * Why: A capture is several files that belong together; one folder per
 *   capture keeps them together and easy to find. The index lets tools read
 *   all captures without opening every folder.
 * Security/quality: The folder is claimed with a single mkdir call, which
 *   fails if the name exists, so an earlier capture is never touched; all
 *   files inside are created with the "must not exist" flag. The manifest is
 *   written last: a folder without manifest is an interrupted capture and is
 *   reported as such when the index is rebuilt.
 */
import { appendFile, mkdir, readdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  buildManifest, bundleFileName, formatIsoWithOffset, localOffsetMinutes, bundleFolderName, evidenceToJson, INDEX_NAME, indexLine, isBundleFolderName, MANIFEST_NAME,
  mediaTypeOf, readTimeStampResponse, sha256Hex, TIMESTAMP_NAME, type BundleFile, type Capture, type EvidenceFile, type EvidenceRecord, type IndexEntry, type PdfAStatus,
  type TlpLabel,
} from '@print-to-pdf/core';

/** Most counters tried for one folder name before giving up. */
const MAX_COUNTER = 99;

/**
 * What: Creates the capture folder under the first free name.
 * Why: Two captures in the same second (or the same article twice) must not
 *   share a folder.
 * Security/quality: mkdir without "recursive" is atomic: it either creates
 *   the folder or fails with EEXIST; there is no window in which two runs
 *   could both claim the same name.
 */
async function claimFolder(outDir: string, capture: Capture): Promise<{ id: string; path: string }> {
  for (let counter = 0; counter <= MAX_COUNTER; counter += 1) {
    const id = bundleFolderName(capture.baseName, capture.retrievedAt, capture.offsetMinutes, counter);
    const path = join(outDir, id);
    try {
      await mkdir(path);
      return { id, path };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
  }
  throw new Error(`No free folder name for ${capture.baseName}`);
}

/**
 * What: Writes one new file into the capture folder and describes it.
 * Why: Every file must end up in the manifest with its checksum.
 * Security/quality: Flag "wx" refuses to overwrite; the checksum is taken
 *   from the bytes that were written.
 */
async function addFile(folder: string, name: string, role: BundleFile['role'], data: Uint8Array, pdfa?: PdfAStatus): Promise<BundleFile> {
  await writeFile(join(folder, name), data, { flag: 'wx', mode: 0o644 });
  return {
    path: name, sha256: await sha256Hex(data), sizeBytes: data.byteLength, mediaType: mediaTypeOf(role), role,
    ...(pdfa === undefined ? {} : { pdfa }),
  };
}

/** What goes into one capture folder besides what the capture itself holds. */
export interface BundleContent {
  /** The PDF/A-2 bytes to save (possibly rebuilt at another level). */
  readonly pdf: Uint8Array;
  readonly pdfa: PdfAStatus;
  readonly tlp: TlpLabel;
  /** Article text as a Markdown file, if one was found. */
  readonly article?: Uint8Array;
  /** Files made by the browser besides the PDF (MHTML, screenshot, WACZ). */
  readonly extras?: ReadonlyArray<{ readonly role: 'mhtml' | 'screenshot' | 'wacz'; readonly data: Uint8Array }>;
  readonly makeRecord: (id: string, files: readonly EvidenceFile[]) => EvidenceRecord;
  /** Builds the PDF/A-3 copy that embeds the finished JSON record. */
  readonly makePdfA3?: (recordJson: Uint8Array) => Promise<{ readonly bytes: Uint8Array; readonly pdfa: PdfAStatus }>;
  /** Gets a checked RFC 3161 answer for the finished manifest, if wanted. */
  readonly stampManifest?: (manifest: Uint8Array) => Promise<{ readonly response: Uint8Array; readonly genTime: Date } | undefined>;
}

/** Result of saving one capture. */
export interface SavedBundle {
  readonly id: string;
  readonly folder: string;
  readonly pdfName: string;
  readonly record: EvidenceRecord;
  /** Time stated by the time-stamp, if one was received. */
  readonly timestampedAt?: Date;
  /** Files as listed in the manifest. */
  readonly files: readonly BundleFile[];
}

/**
 * What: Saves a capture as a folder: PDF/A-2, article text (Markdown), JSON
 *   record, PDF/A-3 copy (which embeds the record and the Markdown),
 *   manifest, time-stamp; then adds a line to index.jsonl.
 * Why: Order matters: the record lists the checksums of PDF and Markdown,
 *   the PDF/A-3 copy embeds the finished record, the manifest lists all of
 *   them, the time-stamp covers the manifest, and the index points to the
 *   finished folder.
 * Security/quality: `makeRecord` receives the final folder name and file
 *   list, so the record always describes the files that really exist.
 */
export async function saveBundle(outDir: string, capture: Capture, content: BundleContent): Promise<SavedBundle> {
  const { id, path } = await claimFolder(outDir, capture);
  const pdfName = bundleFileName(capture.baseName, 'evidence-pdf');
  const pdf = await addFile(path, pdfName, 'evidence-pdf', content.pdf, content.pdfa);
  const recordFiles: EvidenceFile[] = [
    { role: 'evidence-pdf', fileName: pdf.path, sha256: pdf.sha256, sizeBytes: pdf.sizeBytes, pdfa: content.pdfa },
  ];
  const extra: BundleFile[] = [];
  if (content.article !== undefined) {
    const md = await addFile(path, bundleFileName(capture.baseName, 'article-markdown'), 'article-markdown', content.article);
    extra.push(md);
    recordFiles.push({ role: 'article-markdown', fileName: md.path, sha256: md.sha256, sizeBytes: md.sizeBytes, derived: true });
  }
  for (const file of content.extras ?? []) {
    const added = await addFile(path, bundleFileName(capture.baseName, file.role), file.role, file.data);
    extra.push(added);
    recordFiles.push({ role: file.role, fileName: added.path, sha256: added.sha256, sizeBytes: added.sizeBytes });
  }
  const record = content.makeRecord(id, recordFiles);
  const jsonBytes = new TextEncoder().encode(evidenceToJson(record));
  const json = await addFile(path, bundleFileName(capture.baseName, 'evidence-json'), 'evidence-json', jsonBytes);
  const files = [pdf, ...extra, json];
  if (content.makePdfA3 !== undefined) {
    const copy = await content.makePdfA3(jsonBytes);
    files.push(await addFile(path, bundleFileName(capture.baseName, 'evidence-pdfa3'), 'evidence-pdfa3', copy.bytes, copy.pdfa));
  }
  const tlp = content.tlp;
  const manifest = buildManifest({ id, createdAt: capture.retrievedAt, offsetMinutes: capture.offsetMinutes, tlp, files });
  const manifestBytes = new TextEncoder().encode(`${JSON.stringify(manifest, null, 2)}\n`);
  await writeFile(join(path, MANIFEST_NAME), manifestBytes, { flag: 'wx', mode: 0o644 });
  const stamp = content.stampManifest === undefined ? undefined : await content.stampManifest(manifestBytes);
  if (stamp !== undefined) await writeFile(join(path, TIMESTAMP_NAME), stamp.response, { flag: 'wx', mode: 0o644 });
  await appendFile(join(outDir, INDEX_NAME), indexLine(indexEntryFor(record, stamp?.genTime)), { mode: 0o644 });
  return { id, folder: path, pdfName, record, files: manifest.files, ...(stamp === undefined ? {} : { timestampedAt: stamp.genTime }) };
}

/**
 * What: Picks the index fields from a record.
 * Why: The index holds only what is needed to find a capture, plus the
 *   time-stamp time so tools can see which captures have one.
 * Security/quality: Pure function.
 */
function indexEntryFor(record: EvidenceRecord, timestampedAt?: Date): IndexEntry {
  return {
    id: record.id,
    retrievedAt: record.retrieval.retrievedAt,
    url: record.finalUrl,
    title: record.title,
    tlp: record.marking.tlp,
    ...(timestampedAt === undefined ? {} : { timestampedAt: formatIsoWithOffset(timestampedAt, localOffsetMinutes(timestampedAt)) }),
  };
}

/**
 * What: Reads the time stated in a saved time-stamp answer, if there is one.
 * Why: Rebuilding the index should keep the time-stamp information.
 * Security/quality: Only parses the answer; a missing or broken file simply
 *   means "no time-stamp" in the index. Full checking is a separate step.
 */
async function savedStampTime(folder: string): Promise<Date | undefined> {
  try {
    return readTimeStampResponse(new Uint8Array(await readFile(join(folder, TIMESTAMP_NAME)))).genTime;
  } catch {
    return undefined;
  }
}

/** Result of rebuilding the index. */
export interface IndexRebuild {
  readonly entries: number;
  /** Capture folders without a manifest or with an unreadable record. */
  readonly incomplete: readonly string[];
}

/**
 * What: Rebuilds index.jsonl from the capture folders in `outDir`.
 * Why: The extension cannot append to files, and folders may be moved or
 *   deleted by hand; this brings the index back in line with what exists.
 * Security/quality: Only folders whose names match the capture pattern are
 *   read, and only their manifest and the JSON record it names. The new
 *   index is written to a temporary file and then renamed, so readers never
 *   see a half-written index.
 */
export async function rebuildIndex(outDir: string): Promise<IndexRebuild> {
  const names = (await readdir(outDir, { withFileTypes: true }))
    .filter((entry) => entry.isDirectory() && isBundleFolderName(entry.name))
    .map((entry) => entry.name)
    .sort();
  const lines: string[] = [];
  const incomplete: string[] = [];
  for (const name of names) {
    try {
      const manifest = JSON.parse(await readFile(join(outDir, name, MANIFEST_NAME), 'utf8')) as {
        files?: Array<{ path?: unknown; role?: unknown }>;
      };
      const recordFile = manifest.files?.find((file) => file.role === 'evidence-json')?.path;
      if (typeof recordFile !== 'string' || /[/\\]/u.test(recordFile)) throw new Error('no record');
      const record = JSON.parse(await readFile(join(outDir, name, recordFile), 'utf8')) as EvidenceRecord;
      lines.push(indexLine(indexEntryFor(record, await savedStampTime(join(outDir, name)))));
    } catch {
      incomplete.push(name);
    }
  }
  const temp = join(outDir, `.${INDEX_NAME}.${process.pid}.tmp`);
  await writeFile(temp, lines.join(''), { mode: 0o644 });
  await rename(temp, join(outDir, INDEX_NAME));
  return { entries: lines.length, incomplete };
}
