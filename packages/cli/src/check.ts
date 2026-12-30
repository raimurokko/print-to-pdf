/**
 * What: Checks saved capture folders again: every file against the
 *   manifest's checksums, the time-stamp against the manifest, and, if a
 *   validator is available, each PDF against the PDF/A level it claims.
 * Why: Evidence is often checked long after it was saved, by someone else,
 *   or after it was copied between systems. Captures from the browser
 *   extension can only get their PDF/A check this way.
 * Security/quality: Read-only: nothing in the folders is written or
 *   changed. Only names listed in the manifest are opened, and only plain
 *   file names (no folders, no "..") are accepted, so a tampered manifest
 *   cannot make the check read files elsewhere.
 */
import { checkWaczSignature } from './waczsign.ts';
import { createHash } from 'node:crypto';
import { readdir, stat } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { checkCustody, custodyFileName, custodyLateStampName, custodyStampFolder, custodyStampName, EXTRA_TIMESTAMP, MAX_EVENT_STAMPS, isBundleFolderName, LEGACY_TIMESTAMP_NAME, MANIFEST_NAME, MANIFEST_SCHEMA, statedManifestHash, TIMESTAMP_CHECK_NAME, TIMESTAMP_NAME, TIMESTAMP_REPORT_NAME, type DeviceRecord } from '@print-to-pdf/core';
import { readFollowed, readPlainFile } from './plainfile.ts';
import { qualifiedLevel, type QualifiedLevel } from './qualification.ts';
import { verifyTimeStamp } from './timestamp.ts';
import type { ListCheck, TrustedLists } from './trustedlist.ts';
import type { Validator } from './validate.ts';
import { openZip } from './zip.ts';
import { checkLineSignature, deviceFingerprint, readLineSignature, type LineSignatureCheck } from './device.ts';

/** Ending of a capture packed as ZIP (see --bundle zip). */
export const BUNDLE_ZIP_ENDING = '.zip';

/**
 * Reads a file that lies next to a capture folder (its chain of custody,
 * the stamp folder "<id>_custody/…", the private record) by its name
 * relative to that place.
 */
export type SideReader = (name: string) => Promise<Uint8Array | undefined>;

/** Read access to the files of one capture, in a folder, a ZIP or a case. */
export interface CaptureSource {
  readonly id: string;
  readonly names: readonly string[];
  read(name: string): Promise<Uint8Array | undefined>;
  /** Files next to the capture; for folders and ZIPs the parent folder. */
  readonly side?: SideReader;
}

/**
 * What: A side reader for a folder on disk.
 * Why: Folders and ZIPs keep their chain and private record next to them.
 * Security/quality: Names may hold one "/" (into "<id>_custody/") and no
 *   "..", so reading never leaves the folder. It never waits for a pipe; in
 *   a case ("inCase") it follows no link either.
 */
export function folderSide(dir: string, inCase = false): SideReader {
  return async (name) => {
    const parts = name.split('/');
    if (parts.length > 2 || parts.some((p) => p === '' || p === '.' || p === '..' || p.includes('\\'))) return undefined;
    return (inCase ? readPlainFile : readFollowed)(join(dir, ...parts)).catch(() => undefined);
  };
}

/**
 * What: Opens a capture folder or a capture ZIP for reading.
 * Why: Checks and the index work the same on both forms.
 * Security/quality: ZIPs are read fully into memory with the strict reader;
 *   only entries inside the capture's own folder are used. Folder reads
 *   take plain names only. For "inCase" see folderSide.
 */
export async function openCapture(path: string, inCase = false): Promise<CaptureSource> {
  const name = basename(path);
  if (name.endsWith(BUNDLE_ZIP_ENDING)) {
    const id = name.slice(0, -BUNDLE_ZIP_ENDING.length);
    const zip = openZip(await readFollowed(path));
    const prefix = `${id}/`;
    // Entries outside the capture's own folder are listed under their full
    // name, so the check reports them as not belonging to the manifest.
    const names = zip.names.map((entry) => (entry.startsWith(prefix) && !entry.slice(prefix.length).includes('/') ? entry.slice(prefix.length) : `(zip) ${entry}`));
    return {
      id,
      names: names.sort(),
      read: (file) => Promise.resolve(file.includes('/') || file.startsWith('(zip) ') ? undefined : zip.read(`${prefix}${file}`)),
    };
  }
  return {
    id: name,
    names: (await readdir(path)).filter((file) => !file.startsWith('.')).sort(),
    read: async (file) => {
      if (/[/\\]/u.test(file) || file === '.' || file === '..') return undefined;
      try {
        return await (inCase ? readPlainFile : readFollowed)(join(path, file));
      } catch {
        return undefined;
      }
    },
    ...(inCase ? { side: folderSide(dirname(path), true) } : {}),
  };
}

/** Result of checking one capture folder. */
export interface FolderCheck {
  readonly folder: string;
  readonly id: string;
  /**
   * True if every listed file is present and unchanged and the time-stamp,
   * if any, is valid. Without a time-stamp, "unchanged" only means "matches
   * the manifest": whoever changes a file can also change the manifest.
   */
  readonly ok: boolean;
  readonly checkedFiles: number;
  readonly missing: readonly string[];
  readonly changed: readonly string[];
  /** Files in the folder that the manifest does not list. */
  readonly unlisted: readonly string[];
  readonly timestamp: {
    readonly status: 'valid' | 'invalid' | 'none';
    readonly genTime?: Date;
    readonly problem?: string;
    /** Qualification found now, if it was checked (see manifest.tsr.json). */
    readonly qualified?: QualifiedLevel;
    readonly list?: ListCheck;
  };
  /** "error": the validator could not finish; this is not a finding about the file. */
  readonly pdfa: ReadonlyArray<{ readonly path: string; readonly target: string; readonly result: 'pass' | 'fail' | 'error' }>;
  /** Set if the manifest itself could not be read. */
  readonly problem?: string;
  /** Chain of custody next to the folder: checked, broken, or none. */
  readonly custody?: {
    readonly status: 'valid' | 'invalid';
    readonly events: number;
    /** Events with a valid time-stamp of their own. */
    readonly stamped: number;
    /** Time of the last stamped event (compare with receipts of others). */
    readonly lastStampedAt?: Date;
    readonly problem?: string;
    /** Further stamps (other authorities) that do not fit their line. */
    readonly extraInvalid?: number;
    /** Stamps added later (--stamp-missing): valid ones, and ones that do not fit. */
    readonly late?: number;
    readonly lateInvalid?: number;
    /** Hand-overs without a receipt in this chain. */
    readonly openHandovers?: readonly number[];
    /** Receipts from before receipts had to name their hand-over. */
    readonly unlinkedReceipts?: readonly number[];
    /** Lines signed by a device, each with the time its stamp proves. */
    readonly signedLines?: readonly SignedLine[];
  };
  /** Private record next to the folder against the manifest's commitment. */
  readonly privateRecord?: 'matches' | 'differs' | 'not-present';
  /** Extra time-stamps over the manifest (manifest.2.tsr …), each checked. */
  readonly extraTimestamps?: ReadonlyArray<{ readonly file: string; readonly status: 'valid' | 'invalid'; readonly genTime?: Date; readonly problem?: string }>;
  /**
   * The readable stamp summary (timestamp-report.md), if present: it is not
   * covered by the stamp, so it is compared with what was verified.
   */
  readonly timestampReport?: { readonly status: 'consistent' | 'inconsistent'; readonly problem?: string };
  /** Signatures found in web archives (WACZ), each checked. */
  readonly waczSignatures?: ReadonlyArray<{ readonly file: string; readonly status: 'valid' | 'invalid'; readonly detail: string }>;
}

/** Manifest entries as read from disk (untrusted). */
interface ManifestFile {
  path?: unknown;
  sha256?: unknown;
  sizeBytes?: unknown;
  pdfa?: { target?: unknown };
}

/**
 * What: Finds the capture folders and capture ZIPs to check.
 * Why: The user may point at one capture or at a folder full of them.
 * Security/quality: Only folder names in the capture pattern are taken
 *   from a parent folder; sorted for a stable report.
 */
export async function captureFolders(path: string): Promise<string[]> {
  const name = basename(path);
  if (isBundleFolderName(name) || (name.endsWith(BUNDLE_ZIP_ENDING) && isBundleFolderName(name.slice(0, -BUNDLE_ZIP_ENDING.length)))) {
    await stat(path);
    return [path];
  }
  const entries = await readdir(path, { withFileTypes: true });
  return entries
    .filter((entry) =>
      (entry.isDirectory() && isBundleFolderName(entry.name)) ||
      (entry.isFile() && entry.name.endsWith(BUNDLE_ZIP_ENDING) && isBundleFolderName(entry.name.slice(0, -BUNDLE_ZIP_ENDING.length))))
    .map((entry) => join(path, entry.name))
    .sort();
}

/** A line signed by a device, for the device register of a case. */
export interface SignedLine {
  readonly seq: number;
  readonly deviceId: string;
  /** Fingerprint of the key that made the signature. */
  readonly fingerprint: string;
  /** Earliest time a valid stamp of the line proves, if any. */
  readonly provenAt?: Date;
}

/**
 * What: Checks the device signature of one line, if the line names a device.
 * Why: Shared by chains and case logs.
 * Security/quality: A line that names a device must carry a valid
 *   signature of that device; a missing, broken or foreign signature is a
 *   problem, never a silent "unsigned". "why" gives the kind of a signature
 *   problem, so the caller need not read the text. Returns the record on
 *   success.
 */
export async function lineDeviceProblem(folder: string | SideReader, seq: number, line: string): Promise<{ problem?: string; why?: LineSignatureCheck; record?: DeviceRecord }> {
  let device: unknown;
  try {
    device = (JSON.parse(line) as { device?: unknown }).device;
  } catch {
    return {};
  }
  if (device === undefined) return {};
  if (typeof device !== 'string') return { problem: `event ${seq}: bad device` };
  const read = await readLineSignature(folder, seq, device);
  const result = checkLineSignature(line, device, read.signature, read.record);
  if (result === 'valid') return { ...(read.record === undefined ? {} : { record: read.record }) };
  const why = result === 'missing' ? 'device signature missing' : result === 'unknown-device' ? 'device record missing' : 'device signature not valid';
  return { problem: `event ${seq}: ${why}`, why: result };
}

/**
 * What: Checks the time-stamps of the chain's events ("<id>_custody/<n>.tsr").
 * Why: They fix when each event existed and in which order; a line that was
 *   rewritten later, or events put in another order, show up here.
 * Security/quality: Each stamp must be valid for exactly the bytes of its
 *   line, and stamp times must not go backwards, nor lie before the
 *   capture's own time-stamp. Events without a stamp (chains of older
 *   versions, offline work, --no-timestamp) are counted, not refused. The
 *   check cannot see events deleted from the end together with their stamps;
 *   the time of the last stamped event is reported so it can be compared
 *   with receipts held by others.
 */
export async function checkCustodyStamps(
  sideOrFolder: string | SideReader,
  id: string,
  chain: string,
  custody: NonNullable<FolderCheck['custody']>,
  captureStampedAt: Date | undefined,
  lists: TrustedLists | undefined,
  verify: (tsr: Uint8Array, digest: Uint8Array, anchors?: Parameters<typeof verifyTimeStamp>[3]) => Promise<Date> = async (tsr, digest, anchors) =>
    (await verifyTimeStamp(tsr, digest, undefined, anchors)).token.genTime,
): Promise<NonNullable<FolderCheck['custody']>> {
  const lines = chain.split('\n').filter((l) => l !== '');
  const side = typeof sideOrFolder === 'string' ? folderSide(sideOrFolder) : sideOrFolder;
  const stampFile = (name: string) => side(`${custodyStampFolder(id)}/${name}`);
  const anchors = lists === undefined ? undefined : (c: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(c);
  let stamped = 0;
  let extraInvalid = 0;
  let late = 0;
  let lateInvalid = 0;
  let last: Date | undefined = captureStampedAt;
  let lastStampedAt: Date | undefined;
  const signedLines: SignedLine[] = [];
  for (const [index, line] of lines.entries()) {
    const seq = index + 1;
    const signed = await lineDeviceProblem(stampFile, seq, line);
    if (signed.problem !== undefined) return { ...custody, status: 'invalid', stamped, problem: signed.problem };
    let provenAt: Date | undefined;
    // Further stamps from other authorities (--timestamp-all) must each fit
    // the line; a bad one is counted and reported, the main one decides.
    for (let n = 2; n <= MAX_EVENT_STAMPS; n += 1) {
      const more = await stampFile(custodyStampName(seq, n));
      if (more === undefined) continue;
      await verify(new Uint8Array(more), createHash('sha256').update(line, 'utf8').digest(), anchors).catch(() => {
        extraInvalid += 1;
      });
    }
    // A stamp added later only shows that the line existed by then; it is
    // checked against its line but kept out of the order check.
    const lateTsr = await stampFile(custodyLateStampName(seq));
    if (lateTsr !== undefined) {
      const fits = await verify(new Uint8Array(lateTsr), createHash('sha256').update(line, 'utf8').digest(), anchors).then((t) => t, () => undefined);
      if (fits !== undefined) {
        late += 1;
        provenAt = fits;
      } else lateInvalid += 1;
    }
    const tsr = await stampFile(custodyStampName(seq));
    const note = (at: Date | undefined): void => {
      if (signed.record !== undefined) signedLines.push({ seq, deviceId: signed.record.deviceId, fingerprint: deviceFingerprint(signed.record), ...(at === undefined ? {} : { provenAt: at }) });
    };
    if (tsr === undefined) {
      note(provenAt);
      continue;
    }
    let genTime: Date;
    try {
      genTime = await verify(new Uint8Array(tsr), createHash('sha256').update(line, 'utf8').digest(), anchors);
    } catch (error) {
      return { ...custody, status: 'invalid', stamped, problem: `event ${seq}: time-stamp not valid (${(error as Error).message})` };
    }
    if (last !== undefined && genTime.getTime() < last.getTime()) {
      return { ...custody, status: 'invalid', stamped, problem: `event ${seq}: time-stamp earlier than the event before it` };
    }
    last = genTime;
    lastStampedAt = genTime;
    stamped += 1;
    note(provenAt !== undefined && provenAt.getTime() < genTime.getTime() ? provenAt : genTime);
  }
  return { ...custody, stamped, ...(signedLines.length === 0 ? {} : { signedLines }), ...(lastStampedAt === undefined ? {} : { lastStampedAt }), ...(extraInvalid === 0 ? {} : { extraInvalid }), ...(late === 0 ? {} : { late }), ...(lateInvalid === 0 ? {} : { lateInvalid }) };
}

/**
 * What: Checks one capture folder.
 * Why: See module comment.
 * Security/quality: Every problem is reported, none stops the check.
 */
export async function checkFolder(folderOrSource: string | { readonly label: string; readonly source: CaptureSource }, validator?: Validator, lists?: TrustedLists): Promise<FolderCheck> {
  let source: CaptureSource;
  const folder = typeof folderOrSource === 'string' ? folderOrSource : folderOrSource.label;
  try {
    source = typeof folderOrSource === 'string' ? await openCapture(folderOrSource) : folderOrSource.source;
  } catch (error) {
    const id = basename(folder);
    return { folder, id, ok: false, checkedFiles: 0, missing: [], changed: [], unlisted: [], pdfa: [], timestamp: { status: 'none' }, problem: (error as Error).message };
  }
  const id = source.id;
  const empty = { folder, id, checkedFiles: 0, missing: [], changed: [], unlisted: [], pdfa: [] };
  let manifestBytes: Uint8Array;
  let files: ManifestFile[];
  let captureId: string | undefined;
  let commitment: string | undefined;
  try {
    const read = await source.read(MANIFEST_NAME);
    if (read === undefined) throw new Error('missing');
    manifestBytes = read;
    const manifest = JSON.parse(new TextDecoder().decode(manifestBytes)) as { schema?: unknown; files?: unknown; captureId?: unknown; privateRecord?: { sha256?: unknown } };
    if (manifest.schema !== MANIFEST_SCHEMA || !Array.isArray(manifest.files)) throw new Error('not a manifest of this tool');
    files = manifest.files as ManifestFile[];
    captureId = typeof manifest.captureId === 'string' ? manifest.captureId : undefined;
    commitment = typeof manifest.privateRecord?.sha256 === 'string' ? manifest.privateRecord.sha256 : undefined;
  } catch (error) {
    return { ...empty, ok: false, timestamp: { status: 'none' }, problem: `manifest.json: ${(error as Error).message}` };
  }
  const missing: string[] = [];
  const changed: string[] = [];
  const pdfa: Array<{ path: string; target: string; result: 'pass' | 'fail' | 'error' }> = [];
  const listed = new Set<string>([MANIFEST_NAME, TIMESTAMP_NAME, LEGACY_TIMESTAMP_NAME, TIMESTAMP_CHECK_NAME, TIMESTAMP_REPORT_NAME, ...source.names.filter((n) => EXTRA_TIMESTAMP.test(n))]);
  const waczSignatures: Array<{ file: string; status: 'valid' | 'invalid'; detail: string }> = [];
  for (const file of files) {
    const name = typeof file.path === 'string' ? file.path : '';
    if (name === '' || /[/\\]/u.test(name) || name === '.' || name === '..') {
      changed.push(String(file.path));
      continue;
    }
    listed.add(name);
    const data = await source.read(name);
    if (data === undefined) {
      missing.push(name);
      continue;
    }
    const hash = createHash('sha256').update(data).digest('hex');
    if (hash !== file.sha256 || data.length !== file.sizeBytes) {
      changed.push(name);
      continue;
    }
    // A signed web archive is checked like a replay tool would (see waczsign.ts).
    if (name.endsWith('.wacz')) {
      const sig = checkWaczSignature(data);
      if (sig.status === 'valid') waczSignatures.push({ file: name, status: 'valid', detail: sig.publicKeySha256 });
      else if (sig.status === 'invalid') waczSignatures.push({ file: name, status: 'invalid', detail: sig.problem });
    }
    const target = file.pdfa?.target;
    if (validator !== undefined && validator.kind !== 'none' && typeof target === 'string' && /^[23][abu]$/u.test(target)) {
      pdfa.push({ path: name, target, result: await validator.check(data, target) });
    }
  }
  const unlisted = source.names.filter((name) => !listed.has(name)).sort();
  let timestamp: FolderCheck['timestamp'] = { status: 'none' };
  // No time-stamp file is allowed (extension captures, --no-timestamp).
  const tsr = (await source.read(TIMESTAMP_NAME)) ?? (await source.read(LEGACY_TIMESTAMP_NAME));
  if (tsr !== undefined) {
    try {
      const anchors = lists === undefined ? undefined : (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain);
      const { token, chain, root } = await verifyTimeStamp(tsr, createHash('sha256').update(manifestBytes).digest(), undefined, anchors);
      timestamp = { status: 'valid', genTime: token.genTime };
      // The qualification is checked again (never just read back) when the
      // capture has a check file, the token claims to be qualified, or the
      // chain needed the trusted list. The user's own statement is taken
      // from the saved check file, as it is only a statement.
      const checkFile = await source.read(TIMESTAMP_CHECK_NAME);
      if (lists !== undefined && (checkFile !== undefined || token.qualifiedStatement || root.startsWith('EU trusted list'))) {
        let userStatement = false;
        try {
          userStatement = checkFile !== undefined && (JSON.parse(new TextDecoder().decode(checkFile)) as { userStatement?: unknown }).userStatement === true;
        } catch {
          userStatement = false;
        }
        const list = await lists.check(chain, token.genTime);
        timestamp = { ...timestamp, qualified: qualifiedLevel(list, token.qualifiedStatement, userStatement), list };
      }
    } catch (error) {
      timestamp = { status: 'invalid', problem: (error as Error).message };
    }
  }
  // Extra stamps from further authorities: each must be a valid stamp over
  // the same manifest bytes. Their trust chains are checked like the main one.
  const extraTimestamps: Array<{ file: string; status: 'valid' | 'invalid'; genTime?: Date; problem?: string }> = [];
  for (const file of source.names.filter((n) => EXTRA_TIMESTAMP.test(n)).sort()) {
    const bytes = await source.read(file);
    if (bytes === undefined) continue;
    try {
      const anchors = lists === undefined ? undefined : (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain);
      const { token } = await verifyTimeStamp(bytes, createHash('sha256').update(manifestBytes).digest(), undefined, anchors);
      extraTimestamps.push({ file, status: 'valid', genTime: token.genTime });
    } catch (error) {
      extraTimestamps.push({ file, status: 'invalid', problem: (error as Error).message });
    }
  }
  // Chain of custody and private record live next to the folder; both are
  // optional, but if present they must fit this capture.
  const side = source.side ?? folderSide(dirname(folder));
  let custody: FolderCheck['custody'];
  const chainBytes = await side(custodyFileName(id));
  const chain = chainBytes === undefined ? undefined : new TextDecoder().decode(chainBytes);
  if (chain !== undefined) {
    const result = await checkCustody(chain, {
      ...(captureId === undefined ? {} : { captureId }),
      manifestSha256: createHash('sha256').update(manifestBytes).digest('hex'),
    });
    custody = {
      status: result.ok ? 'valid' : 'invalid',
      events: result.events.length,
      stamped: 0,
      ...(result.problem === undefined ? {} : { problem: result.problem }),
      ...((result.openHandovers ?? []).length === 0 ? {} : { openHandovers: result.openHandovers }),
      ...((result.unlinkedReceipts ?? []).length === 0 ? {} : { unlinkedReceipts: result.unlinkedReceipts }),
    };
    if (result.ok) custody = await checkCustodyStamps(side, id, chain, custody, timestamp.genTime, lists);
  }
  let privateRecord: FolderCheck['privateRecord'];
  if (commitment !== undefined) {
    const bytes = await side(`${id}_private.json`);
    privateRecord = bytes === undefined ? 'not-present' : createHash('sha256').update(bytes).digest('hex') === commitment ? 'matches' : 'differs';
  }
  // The stamp summary is written after the stamp and not covered by it.
  // Whoever can write to the folder could put in a convincing one, so it is
  // held against the verified stamps: same manifest hash, one row per stamp
  // file, the same times, and the qualification found again if it was
  // checked now. The authority name cannot be checked this way and is
  // reported as stated only.
  const summaryBytes = await source.read(TIMESTAMP_REPORT_NAME);
  const timestampReport = summaryBytes === undefined ? undefined : compareStampSummary(new TextDecoder().decode(summaryBytes), createHash('sha256').update(manifestBytes).digest('hex'), timestamp, extraTimestamps);
  const ok =
    missing.length === 0 &&
    changed.length === 0 &&
    timestamp.status !== 'invalid' &&
    pdfa.every((p) => p.result !== 'fail') &&
    custody?.status !== 'invalid' &&
    privateRecord !== 'differs' &&
    timestampReport?.status !== 'inconsistent' &&
    extraTimestamps.every((t) => t.status === 'valid') &&
    waczSignatures.every((w) => w.status === 'valid');
  return {
    folder,
    id,
    ok,
    checkedFiles: files.length - missing.length - changed.length,
    missing,
    changed,
    unlisted,
    timestamp,
    pdfa,
    ...(custody === undefined ? {} : { custody }),
    ...(privateRecord === undefined ? {} : { privateRecord }),
    ...(extraTimestamps.length === 0 ? {} : { extraTimestamps }),
    ...(timestampReport === undefined ? {} : { timestampReport }),
    ...(waczSignatures.length === 0 ? {} : { waczSignatures }),
  };
}

/**
 * What: Compares the readable stamp summary with the stamps verified now.
 * Why: The summary is not covered by any stamp; a reader must not be misled
 *   by an edited or invented one (e.g. a "qualified" stamp that does not
 *   exist).
 * Security/quality: Inconsistent if the stated manifest hash differs, if
 *   there is no valid main stamp, if a row names a stamp file that is not
 *   valid here or is missing for one that is, if a time differs from the
 *   verified time, or if a qualification differs from the one found again.
 */
export function compareStampSummary(
  text: string,
  manifestSha256: string,
  main: FolderCheck['timestamp'],
  extra: ReadonlyArray<{ readonly file: string; readonly status: 'valid' | 'invalid'; readonly genTime?: Date }>,
): { status: 'consistent' | 'inconsistent'; problem?: string } {
  const bad = (problem: string) => ({ status: 'inconsistent' as const, problem });
  if (statedManifestHash(text) !== manifestSha256) return bad('hash');
  if (main.status !== 'valid' || main.genTime === undefined) return bad('no-stamp');
  const verified = new Map<string, number>([[TIMESTAMP_NAME, main.genTime.getTime()]]);
  for (const e of extra) if (e.status === 'valid' && e.genTime !== undefined) verified.set(e.file, e.genTime.getTime());
  const rows = text.split('\n').filter((line) => line.startsWith('| `')).map((line) => line.slice(1, -1).split(' | ').map((c) => c.trim()));
  if (rows.length !== verified.size) return bad('rows');
  for (const [fileCell, , timeCell, qualifiedCell] of rows) {
    const file = (fileCell ?? '').replace(/^`|`$/gu, '');
    const at = verified.get(file);
    // The summary states whole seconds, like every time this tool writes.
    if (at === undefined || Date.parse(timeCell ?? '') !== Math.floor(at / 1000) * 1000) return bad(`time ${file}`);
    if (file === TIMESTAMP_NAME && main.qualified !== undefined && qualifiedCell !== main.qualified) return bad('qualified');
  }
  return { status: 'consistent' };
}
