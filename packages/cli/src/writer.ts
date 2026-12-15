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
import { appendFile, mkdir, readdir, readFile, rename, rmdir, unlink, writeFile } from 'node:fs/promises';
import { createHash, randomUUID } from 'node:crypto';
import { basename, join } from 'node:path';
import { deviceField, stampCustodyLine, type LineStamper } from './custody.ts';
import { withLineSignature } from './device.ts';
import { verifyTimeStamp, type AnchorSource } from './timestamp.ts';
import { captureFolders, openCapture, type CaptureSource } from './check.ts';
import { buildZip, readZip } from './zip.ts';
import {
  buildManifest, bundleFileName, CAPTURE_LOG_NAME, CAPTURE_REPORT_NAME, custodyFileName, custodyStampFolder, nextCustodyLine, topicText, formatIsoWithOffset, localOffsetMinutes, bundleFolderName, evidenceToJson, INDEX_NAME, indexLine, MANIFEST_NAME,
  EXTRA_TIMESTAMP, extraTimestampName, mediaTypeOf, sha1Hex, sha256Hex, TIMESTAMP_CHECK_NAME, TIMESTAMP_NAME, TIMESTAMP_REPORT_NAME, timestampReport, LEGACY_TIMESTAMP_NAME, type BundleFile, type Capture, type EvidenceFile, type EvidenceRecord, type IndexEntry, type PdfAStatus,
  type Locale, type PerformerRole, type TlpLabel,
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
  readonly stampManifest?: (manifest: Uint8Array) => Promise<StampOutcome | undefined>;
  /** Language of the readable time-stamp summary (timestamp-report.md). */
  readonly locale?: Locale;
  /**
   * Builds the capture log once every file but the manifest exists; it is
   * listed in the manifest, so the time-stamp covers it.
   */
  readonly makeLog?: (id: string, captureId: string) => Uint8Array;
  /**
   * Builds the readable technical report (capture-report.md) from the record
   * and the files written so far; listed in the manifest.
   */
  readonly makeReport?: (record: EvidenceRecord, files: readonly BundleFile[], privateRecord: boolean) => Uint8Array;
  /**
   * Builds the private record (kept next to the folder, never inside it);
   * only its salted SHA-256 goes into the manifest.
   */
  readonly makePrivateRecord?: (id: string, captureId: string) => Uint8Array;
  /** Writes the first line of the chain of custody next to the folder. */
  readonly custody?: { readonly actor?: string; readonly performerRole?: PerformerRole; readonly now: () => Date; readonly stamp?: LineStamper };
}

/** A checked time-stamp, and its qualification check if one was made. */
export interface StampOutcome {
  readonly response: Uint8Array;
  readonly genTime: Date;
  /** Name of the authority that gave the main stamp. */
  readonly authority?: string;
  /** JSON of the qualification check (manifest.tsr.json). */
  readonly check?: Uint8Array;
  /** Level from that check, for the index. */
  readonly qualified?: string;
  /** Further stamps over the same manifest (--timestamp-all), in list order. */
  readonly extra?: ReadonlyArray<{ readonly response: Uint8Array; readonly genTime: Date; readonly authority: string }>;
}

/** Result of saving one capture. */
export interface SavedBundle {
  readonly id: string;
  readonly folder: string;
  readonly pdfName: string;
  readonly record: EvidenceRecord;
  /** Time stated by the time-stamp, if one was received. */
  readonly timestampedAt?: Date;
  /** Qualification level, if the time-stamp was checked for it. */
  readonly timestampQualified?: string;
  /** Files as listed in the manifest. */
  readonly files: readonly BundleFile[];
  /** Chain of custody file next to the folder, if one was started. */
  readonly custodyPath?: string;
  /** Time of the time-stamp over the first chain line, if one was got. */
  readonly custodyStampedAt?: Date;
  /** True if the first chain line was meant to be stamped but was not. */
  readonly custodyStampFailed?: true;
  /** Private record next to the folder, if one was written. */
  readonly privatePath?: string;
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
  const pdfName = bundleFileName(capture.baseName, 'evidence-pdf', content.pdfa.target);
  const pdf = await addFile(path, pdfName, 'evidence-pdf', content.pdf, content.pdfa);
  const recordFiles: EvidenceFile[] = [
    { role: 'evidence-pdf', fileName: pdf.path, sha256: pdf.sha256, sha1: await sha1Hex(content.pdf), sizeBytes: pdf.sizeBytes, pdfa: content.pdfa },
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
    files.push(await addFile(path, bundleFileName(capture.baseName, 'evidence-pdfa3', copy.pdfa.target), 'evidence-pdfa3', copy.bytes, copy.pdfa));
  }
  if (content.makeLog !== undefined) files.push(await addFile(path, CAPTURE_LOG_NAME, 'capture-log', content.makeLog(id, record.captureId)));
  // The private record stays outside the folder, so the folder can be
  // handed over safely; the manifest only commits to it by a salted hash.
  let privatePath: string | undefined;
  let privateSha: string | undefined;
  if (content.makePrivateRecord !== undefined) {
    const bytes = content.makePrivateRecord(id, record.captureId);
    privatePath = join(outDir, privateRecordName(id));
    await writeFile(privatePath, bytes, { flag: 'wx', mode: 0o600 });
    privateSha = await sha256Hex(bytes);
  }
  if (content.makeReport !== undefined) files.push(await addFile(path, CAPTURE_REPORT_NAME, 'capture-report', content.makeReport(record, files, privatePath !== undefined)));
  const tlp = content.tlp;
  const manifest = buildManifest({
    id,
    captureId: record.captureId,
    createdAt: capture.retrievedAt,
    offsetMinutes: capture.offsetMinutes,
    tlp,
    files,
    ...(privateSha === undefined ? {} : { privateRecordSha256: privateSha }),
  });
  const manifestBytes = new TextEncoder().encode(`${JSON.stringify(manifest, null, 2)}\n`);
  await writeFile(join(path, MANIFEST_NAME), manifestBytes, { flag: 'wx', mode: 0o644 });
  const stamp = content.stampManifest === undefined ? undefined : await content.stampManifest(manifestBytes);
  if (stamp !== undefined) await writeFile(join(path, TIMESTAMP_NAME), stamp.response, { flag: 'wx', mode: 0o644 });
  if (stamp?.check !== undefined) await writeFile(join(path, TIMESTAMP_CHECK_NAME), stamp.check, { flag: 'wx', mode: 0o644 });
  // Extra stamps are independent proofs over the same manifest bytes; they
  // need no listing, as each names the manifest's hash itself.
  for (const [i, more] of (stamp?.extra ?? []).entries()) await writeFile(join(path, extraTimestampName(i + 2)), more.response, { flag: 'wx', mode: 0o644 });
  // A readable summary names the authorities and the stamped value (the
  // "hash of the hash list"), which the earlier technical report cannot.
  if (stamp !== undefined) {
    const at = (d: Date) => formatIsoWithOffset(d, capture.offsetMinutes);
    const entries = [
      { file: TIMESTAMP_NAME, authority: stamp.authority ?? '?', genTime: at(stamp.genTime), ...(stamp.qualified === undefined ? {} : { qualified: stamp.qualified }) },
      ...(stamp.extra ?? []).map((more, i) => ({ file: extraTimestampName(i + 2), authority: more.authority, genTime: at(more.genTime) })),
    ];
    await writeFile(join(path, TIMESTAMP_REPORT_NAME), timestampReport(await sha256Hex(manifestBytes), entries, content.locale ?? 'en'), { flag: 'wx', mode: 0o644 });
  }
  // First link of the chain of custody: names the manifest (and its
  // time-stamp), so the chain is anchored in the time-stamped capture.
  let custodyPath: string | undefined;
  let custodyStampedAt: Date | undefined;
  let custodyStampFailed = false;
  if (content.custody !== undefined) {
    const at = content.custody.now();
    const line = await nextCustodyLine(undefined, {
      at: formatIsoWithOffset(at, localOffsetMinutes(at)),
      captureId: record.captureId,
      action: 'captured',
      ...(content.custody.actor === undefined ? {} : { actor: content.custody.actor }),
      ...(content.custody.performerRole === undefined ? {} : { performerRole: content.custody.performerRole }),
      manifestSha256: await sha256Hex(manifestBytes),
      ...(stamp === undefined ? {} : { timestampSha256: await sha256Hex(stamp.response) }),
      ...deviceField(),
    });
    const chainFile = join(outDir, custodyFileName(id));
    custodyPath = chainFile;
    await withLineSignature(join(outDir, custodyStampFolder(id)), 1, line, () => writeFile(chainFile, `${line}\n`, { flag: 'wx', mode: 0o644 }));
    if (content.custody.stamp !== undefined) {
      custodyStampedAt = await stampCustodyLine(outDir, id, 1, line, content.custody.stamp);
      if (custodyStampedAt === undefined) custodyStampFailed = true;
    }
  }
  await appendFile(join(outDir, INDEX_NAME), indexLine(indexEntryFor(record, stamp?.genTime, stamp?.qualified)), { mode: 0o644 });
  return {
    id,
    folder: path,
    pdfName,
    record,
    files: manifest.files,
    ...(stamp === undefined ? {} : { timestampedAt: stamp.genTime }),
    ...(stamp?.qualified === undefined ? {} : { timestampQualified: stamp.qualified }),
    ...(custodyPath === undefined ? {} : { custodyPath }),
    ...(custodyStampedAt === undefined ? {} : { custodyStampedAt }),
    ...(custodyStampFailed ? { custodyStampFailed: true as const } : {}),
    ...(privatePath === undefined ? {} : { privatePath }),
  };
}

/** File name of the private record next to a capture folder. */
export function privateRecordName(id: string): string {
  return `${id}_private.json`;
}

/**
 * What: Picks the index fields from a record.
 * Why: The index holds only what is needed to find a capture, plus the
 *   time-stamp time so tools can see which captures have one.
 * Security/quality: Pure function.
 */
function indexEntryFor(record: EvidenceRecord, timestampedAt?: Date, qualified?: string): IndexEntry {
  return {
    id: record.id,
    ...(typeof record.captureId === 'string' ? { captureId: record.captureId } : {}),
    retrievedAt: record.retrieval.retrievedAt,
    url: record.finalUrl,
    title: record.title,
    tlp: record.marking.tlp,
    ...(timestampedAt === undefined ? {} : { timestampedAt: formatIsoWithOffset(timestampedAt, localOffsetMinutes(timestampedAt)) }),
    ...(timestampedAt === undefined || qualified === undefined ? {} : { timestampQualified: qualified }),
    ...(record.topics === undefined ? {} : { topics: record.topics.map(topicText) }),
    ...(record.tags === undefined ? {} : { tags: [...record.tags] }),
  };
}

/**
 * What: Reads the time of a saved time-stamp, if it is valid for this
 *   manifest.
 * Why: Rebuilding the index should keep the time-stamp information, but
 *   only for time-stamps that really belong to the capture.
 * Security/quality: The answer is fully checked (signature, chain, and that
 *   it stamps exactly these manifest bytes); a copied or forged file means
 *   "no time-stamp" in the index.
 */
export async function savedStampTime(source: CaptureSource, manifestBytes: Uint8Array, anchors?: AnchorSource): Promise<{ genTime: Date; qualified?: string } | undefined> {
  try {
    const tsr = (await source.read(TIMESTAMP_NAME)) ?? (await source.read(LEGACY_TIMESTAMP_NAME));
    if (tsr === undefined) return undefined;
    const { token } = await verifyTimeStamp(tsr, createHash('sha256').update(manifestBytes).digest(), undefined, anchors);
    // The saved level is only taken over if the check file belongs to this
    // very time-stamp (same serial); it is not re-checked here.
    const check = await source.read(TIMESTAMP_CHECK_NAME);
    const saved = check === undefined ? undefined : (JSON.parse(new TextDecoder().decode(check)) as { qualified?: unknown; timestamp?: { serial?: unknown } });
    const qualified = saved?.timestamp?.serial === token.serial && typeof saved.qualified === 'string' ? saved.qualified : undefined;
    return qualified === undefined ? { genTime: token.genTime } : { genTime: token.genTime, qualified };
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
 * Security/quality: Only folders and ZIPs whose names match the capture
 *   pattern are read, and only their manifest and the JSON record it names
 *   (ZIPs through the strict reader). The new
 *   index is written to a temporary file and then renamed, so readers never
 *   see a half-written index.
 */
export async function rebuildIndex(outDir: string, anchors?: AnchorSource): Promise<IndexRebuild> {
  const paths = await captureFolders(outDir);
  const lines: string[] = [];
  const incomplete: string[] = [];
  for (const path of paths) {
    try {
      const source = await openCapture(path);
      const manifestBytes = await source.read(MANIFEST_NAME);
      if (manifestBytes === undefined) throw new Error('no manifest');
      const manifest = JSON.parse(new TextDecoder().decode(manifestBytes)) as { files?: Array<{ path?: unknown; role?: unknown; sha256?: unknown }> };
      const entry = manifest.files?.find((file) => file.role === 'evidence-json');
      const recordFile = entry?.path;
      if (typeof recordFile !== 'string') throw new Error('no record');
      const recordBytes = await source.read(recordFile);
      // The record must be the one the manifest lists; a changed record is
      // reported as incomplete instead of being indexed.
      if (recordBytes === undefined || createHash('sha256').update(recordBytes).digest('hex') !== entry?.sha256) throw new Error('record changed');
      const record = JSON.parse(new TextDecoder().decode(recordBytes)) as EvidenceRecord;
      const stamp = await savedStampTime(source, manifestBytes, anchors);
      lines.push(indexLine(indexEntryFor(record, stamp?.genTime, stamp?.qualified)));
    } catch {
      incomplete.push(basename(path));
    }
  }
  // Random name and "must not exist": a planted file or link of the same
  // name cannot be followed.
  const temp = join(outDir, `.${INDEX_NAME}.${randomUUID()}.tmp`);
  await writeFile(temp, lines.join(''), { flag: 'wx', mode: 0o644 });
  await rename(temp, join(outDir, INDEX_NAME));
  return { entries: lines.length, incomplete };
}

/**
 * What: Packs a finished capture folder into "<folder name>.zip" next to it
 *   and removes the folder.
 * Why: One file is easier to pass on, attach or upload than a folder. The
 *   ZIP holds the folder itself, so unpacking gives back the same folder.
 * Security/quality: The ZIP is written with "must not exist", read back and
 *   compared byte for byte with the files before anything is removed. Only
 *   the files this tool wrote are removed; if the folder holds anything
 *   else, it is kept.
 */
export async function packBundle(saved: SavedBundle): Promise<string> {
  const names = [
    ...saved.files.map((file) => file.path),
    MANIFEST_NAME,
    // Every stamp file that exists goes along: main stamp, qualification
    // check, extra stamps (--timestamp-all) and the stamp summary. Before,
    // extra stamps stayed behind and kept the folder alive.
    ...(await readdir(saved.folder)).filter((name) => name === TIMESTAMP_NAME || name === TIMESTAMP_CHECK_NAME || name === TIMESTAMP_REPORT_NAME || EXTRA_TIMESTAMP.test(name)).sort(),
  ];
  const contents = new Map<string, Uint8Array>();
  for (const name of names) contents.set(name, new Uint8Array(await readFile(join(saved.folder, name))));
  const zip = await buildZip(
    names.map((name) => ({ name: `${saved.id}/${name}`, data: contents.get(name) as Uint8Array, deflate: /\.(json|md|mhtml|tsr)$/u.test(name) })),
    saved.record.retrieval.retrievedAt === '' ? new Date() : new Date(saved.record.retrieval.retrievedAt),
  );
  const zipPath = `${saved.folder}.zip`;
  await writeFile(zipPath, zip, { flag: 'wx', mode: 0o644 });
  const back = readZip(new Uint8Array(await readFile(zipPath)));
  for (const name of names) {
    const a = back.get(`${saved.id}/${name}`);
    const b = contents.get(name);
    if (a === undefined || b === undefined || Buffer.compare(Buffer.from(a), Buffer.from(b)) !== 0) throw new Error(`ZIP check failed for ${name}`);
  }
  for (const name of names) await unlink(join(saved.folder, name));
  await rmdir(saved.folder).catch(() => undefined);
  return zipPath;
}
