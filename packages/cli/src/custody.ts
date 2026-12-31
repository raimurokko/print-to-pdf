/**
 * What: Adds an event (handed over, received, exported, checked …) to the
 *   chain of custody of a capture: "<id>_custody.jsonl" next to the folder
 *   or ZIP. Also lists a chain, writes a receipt file for the other side,
 *   and time-stamps events that have no stamp yet.
 * Why: What happens to a capture after it was made must be documented step
 *   by step (Berkeley Protocol, court practice). The capture itself is never
 *   touched. When the capture lies in a case, the case log records the new
 *   head of the chain, so the stamped case log anchors the chain as well.
 * Security/quality: An event is only added to an intact chain: the whole
 *   chain is checked first, and a broken one is refused rather than
 *   extended. The event names the SHA-256 of the manifest as it is now, so
 *   a later change of the capture shows. Appending opens the file in append
 *   mode only; nothing is rewritten. Stamp files are created "must not
 *   exist", so a stamp is never replaced.
 */
import { createHash } from 'node:crypto';
import { appendFile, mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import {
  CASE_FILE,
  CASE_LOG_FILE,
  checkCaseLog,
  checkCustody,
  custodyFileName,
  custodyLateStampName,
  custodyStampFolder,
  custodyStampName,
  formatIsoWithOffset,
  localOffsetMinutes,
  MANIFEST_NAME,
  MAX_EVENT_STAMPS,
  nextCustodyLine,
  TIMESTAMP_NAME,
  versionName,
  versionNumber,
  type CustodyAction,
  type CustodyEvent,
  type LineRef,
  type PerformerRole,
} from '@print-to-pdf/core';
import { refuseNotReal } from './caseentries.ts';
import { openCapture } from './check.ts';
import { CaseStore, chainLinePath, deviceFiles, isOcflCase, stampFiles } from './casestore.ts';
import { CaseError } from './caseformat.ts';
import { assertNoStorageOddities, finishCapture, lineMaybeSaved, readForWriting, readOcflCase } from './ocflcase.ts';
import { activeDevice, withLineSignature } from './device.ts';
import { readFollowed, readPlainText } from './plainfile.ts';

/**
 * Gets checked RFC 3161 time-stamps over the bytes of one line: the main
 * one, and with --timestamp-all those of further authorities; undefined if
 * no authority answered.
 */
export type LineStamper = (line: Uint8Array) => Promise<{ readonly response: Uint8Array; readonly genTime: Date; readonly extra?: readonly Uint8Array[] } | undefined>;

/**
 * What: Writes the stamps of one line into a folder: "<seq>.tsr" and,
 *   for further authorities, "<seq>.2.tsr" and on.
 * Why: Chains and case logs keep their stamps the same way.
 * Security/quality: Files are created new ("wx"); at most MAX_EVENT_STAMPS
 *   are written; names come from custodyStampName, which allows numbers
 *   only, so a name can never leave its folder.
 */
export async function writeLineStamps(folder: string, seq: number, got: { readonly response: Uint8Array; readonly extra?: readonly Uint8Array[] }): Promise<number> {
  await mkdir(folder, { recursive: true, mode: 0o755 });
  await writeFile(join(folder, custodyStampName(seq)), got.response, { flag: 'wx', mode: 0o644 });
  // Further stamps are a bonus: one that cannot be written (a leftover
  // file of that name) is skipped, never replaced, and stops nothing.
  let written = 0;
  for (const [i, response] of (got.extra ?? []).slice(0, MAX_EVENT_STAMPS - 1).entries()) {
    const ok = await writeFile(join(folder, custodyStampName(seq, i + 2)), response, { flag: 'wx', mode: 0o644 }).then(() => true, () => false);
    if (ok) written += 1;
  }
  return written;
}

/**
 * What: Time-stamps one line of the chain and saves the answer as
 *   "<id>_custody/<seq>.tsr" next to the chain.
 * Why: A time-stamp per event fixes when each line existed, so the chain
 *   cannot be rewritten later with earlier times (see the module comment).
 * Security/quality: Only the SHA-256 of the line goes to the authority
 *   (the stamper hashes it). The answer is checked by the stamper before it
 *   is written; files are created with "must not exist". A failed stamp
 *   leaves the event in place and is reported, never hidden.
 */
export async function stampCustodyLine(side: string, id: string, seq: number, line: string, stamp: LineStamper): Promise<Date | undefined> {
  const result = await stamp(new TextEncoder().encode(line));
  if (result === undefined) return undefined;
  // A stamp that cannot be saved (say, a leftover file of the same name)
  // counts as not received; the event itself is already in the chain.
  const saved = await writeLineStamps(join(side, custodyStampFolder(id)), seq, result).then(() => true, () => false);
  return saved ? result.genTime : undefined;
}

/** Why an event could not be added. */
export class CustodyError extends Error {
  readonly reason: 'no-chain' | 'broken' | 'no-manifest' | 'no-handover' | 'which-handover' | 'bad-result';
  constructor(reason: CustodyError['reason'], message: string) {
    super(message);
    this.name = 'CustodyError';
    this.reason = reason;
  }
}

/** What the user asked to record. */
export interface CustodyRequest {
  readonly action: CustodyAction;
  readonly actor?: string;
  readonly performerRole?: PerformerRole;
  readonly target?: string;
  readonly note?: string;
  readonly result?: string;
  readonly location?: string;
  /** For "received": the line number of the hand-over; else the only open one. */
  readonly answers?: number;
  /** A file that came out of this step (export, redacted copy). */
  readonly resultFile?: string;
  /** A capture folder or ZIP that came out of this step. */
  readonly resultCapture?: string;
}

/** A capture's chain, read and checked. */
interface Chain {
  /** For a member of a case stored in OCFL: the store and the member's folder name. */
  readonly inCase?: { readonly store: CaseStore; readonly captureId: string; readonly cursor: { head: string | null } };
  readonly file: string;
  readonly text: string;
  readonly lines: readonly string[];
  readonly events: readonly CustodyEvent[];
  readonly open: readonly number[];
  readonly id: string;
  readonly side: string;
  readonly captureId: string;
  readonly manifestSha256: string;
  readonly timestampSha256?: string;
}

/**
 * What: Reads and checks the chain next to a capture folder or ZIP.
 * Why: Appending, listing and stamping all start from a checked chain.
 * Security/quality: The chain must belong to this capture and be intact;
 *   anything else is refused before a byte is written.
 */
async function readChain(capturePath: string, writing = false): Promise<Chain> {
  // In a case nothing may lie behind a link; a loose capture is the user's.
  await refuseNotReal(dirname(capturePath));
  const caseChain = await readCaseChain(capturePath, writing);
  if (caseChain !== undefined) return caseChain;
  const source = await openCapture(capturePath);
  const id = source.id ?? basename(capturePath);
  const side = dirname(capturePath);
  const file = join(side, custodyFileName(id));
  const manifest = await source.read(MANIFEST_NAME);
  if (manifest === undefined) throw new CustodyError('no-manifest', MANIFEST_NAME);
  const text = await readFollowed(file).then((b) => Buffer.from(b).toString('utf8'), () => undefined);
  if (text === undefined) throw new CustodyError('no-chain', file);
  const parsed = JSON.parse(new TextDecoder().decode(manifest)) as { captureId?: unknown };
  const captureId = typeof parsed.captureId === 'string' ? parsed.captureId : '';
  const check = await checkCustody(text, { captureId });
  if (!check.ok) throw new CustodyError('broken', check.problem ?? 'broken');
  const tsr = await source.read(TIMESTAMP_NAME);
  return {
    file,
    text,
    lines: text.split('\n').filter((l) => l !== ''),
    events: check.events,
    open: check.openHandovers ?? [],
    id,
    side,
    captureId,
    manifestSha256: createHash('sha256').update(manifest).digest('hex'),
    ...(tsr === undefined ? {} : { timestampSha256: createHash('sha256').update(tsr).digest('hex') }),
  };
}

/**
 * What: Reads and checks the chain of a member of a case stored in OCFL,
 *   addressed as "<case>/<folder>" like a capture next to its chain.
 * Why: The same commands (custody, --list, --stamp-missing, --receipt)
 *   work on captures inside a case without a separate way to name them.
 * Security/quality: Only when the parent folder is a case stored in OCFL
 *   and its log lists the folder as a member; the chain comes from the
 *   member's object (digest-checked) and must be intact. Only before
 *   writing is a step that a stopped run left begun finished first; one of
 *   this capture that cannot be finished is refused here, before a time-stamp
 *   is asked for.
 */
async function readCaseChain(capturePath: string, writing: boolean): Promise<Chain | undefined> {
  const side = dirname(capturePath);
  if (!(await isOcflCase(side))) return undefined;
  // Read like any case: one still being written (or a working folder of a
  // move) is refused, also for listing.
  const store = (await (writing ? readForWriting : readOcflCase)(side)).store;
  const log = await store.log();
  const members = (await checkCaseLog(log.lines.join('\n'), store.info.caseId)).members;
  const member = members.find((m) => m.folder === basename(capturePath));
  if (member === undefined) return undefined;
  if (writing) await finishCapture(store, member.captureId);
  const source = await store.captureSource(member);
  const manifest = await source.read(MANIFEST_NAME);
  if (manifest === undefined) throw new CustodyError('no-manifest', MANIFEST_NAME);
  const inventory = await store.captureInventory(member.captureId);
  const lines = await store.chain(member.captureId);
  if (lines.length === 0) throw new CustodyError('no-chain', capturePath);
  const text = `${lines.join('\n')}\n`;
  const check = await checkCustody(text, { captureId: member.captureId });
  if (!check.ok) throw new CustodyError('broken', check.problem ?? 'broken');
  const tsr = await source.read(TIMESTAMP_NAME);
  return {
    inCase: { store, captureId: member.captureId, cursor: { head: inventory?.head ?? null } },
    file: `${capturePath} (${custodyFileName(member.folder)})`,
    text,
    lines,
    events: check.events,
    open: check.openHandovers ?? [],
    id: member.folder,
    side,
    captureId: member.captureId,
    manifestSha256: createHash('sha256').update(manifest).digest('hex'),
    ...(tsr === undefined ? {} : { timestampSha256: createHash('sha256').update(tsr).digest('hex') }),
  };
}

/**
 * What: The version name after a given one ("v1" after none).
 * Why: A chain that wrote a step knows its object's new head.
 * Security/quality: Pure.
 */
function followingVersion(head: string | null): string {
  return versionName((head === null ? 0 : (versionNumber(head) ?? 0)) + 1);
}

/**
 * What: Reads one file of a chain's stamp folder ("<seq>.tsr" …).
 * Why: The folder layout and a case keep them in different places.
 * Security/quality: Names are built by the callers from numbers only.
 */
async function chainFile(chain: Chain, name: string): Promise<Uint8Array | undefined> {
  if (chain.inCase !== undefined) {
    const names = await chain.inCase.store.captureNames(chain.inCase.captureId);
    if (!names.includes(`custody/${name}`)) return undefined;
    const source = await chain.inCase.store.captureSource({ captureId: chain.inCase.captureId, folder: chain.id, manifestSha256: chain.manifestSha256 });
    return source.side?.(`${custodyStampFolder(chain.id)}/${name}`);
  }
  return readFollowed(join(chain.side, custodyStampFolder(chain.id), name)).catch(() => undefined);
}

/**
 * What: Writes a new chain line with its device signature and stamps.
 * Why: One step: in a case, one version of the capture's object; next to
 *   a folder, the line appended and its files written.
 * Security/quality: In a case nothing is visible before the whole step
 *   is; next to a folder, the device signature is written first and
 *   removed again if the line cannot be (see withLineSignature). Returns
 *   whether the stamps were saved.
 */
async function writeChainLine(chain: Chain, seq: number, line: string, got: Awaited<ReturnType<LineStamper>>, now: Date): Promise<boolean> {
  if (chain.inCase !== undefined) {
    // Never into a case whose storage holds files this tool would not have
    // written: the new line could make one look as if it belonged to it.
    await assertNoStorageOddities(await readOcflCase(chain.inCase.store.dir));
    const files = new Map<string, Uint8Array>([[chainLinePath(seq), new TextEncoder().encode(`${line}\n`)]]);
    for (const [k, v] of deviceFiles('custody/', seq, line)) files.set(k, v);
    for (const [k, v] of stampFiles('custody/', seq, got)) files.set(k, v);
    // Only on the version this chain was read at: a run that wrote in
    // between makes this step fail instead of replacing its line.
    await chain.inCase.store.commitCapture(chain.inCase.captureId, files, now, chain.inCase.cursor.head).catch((error: unknown) => lineMaybeSaved(error, { part: 'custody', seq, action: (JSON.parse(line) as CustodyEvent).action, capture: join(chain.side, chain.id) }));
    chain.inCase.cursor.head = followingVersion(chain.inCase.cursor.head);
    return got !== undefined;
  }
  await withLineSignature(join(chain.side, custodyStampFolder(chain.id)), seq, line, () => appendFile(chain.file, `${line}\n`, { mode: 0o644 }));
  if (got === undefined) return false;
  // A stamp that cannot be saved (say, a leftover file of the same name)
  // counts as not received; the event itself is already in the chain.
  return writeLineStamps(join(chain.side, custodyStampFolder(chain.id)), seq, got).then(() => true, () => false);
}

/**
 * What: Adds one stamp file to a chain's stamp folder.
 * Why: Late stamps (--stamp-missing).
 * Security/quality: Never replaces a file; in a case, a new version.
 */
async function addChainFile(chain: Chain, name: string, data: Uint8Array, now: Date): Promise<boolean> {
  if (chain.inCase !== undefined) {
    if ((await chainFile(chain, name)) !== undefined) return false;
    await assertNoStorageOddities(await readOcflCase(chain.inCase.store.dir));
    const inCase = chain.inCase;
    return inCase.store.commitCapture(inCase.captureId, new Map([[`custody/${name}`, data]]), now, inCase.cursor.head).then(
      () => {
        inCase.cursor.head = followingVersion(inCase.cursor.head);
        return true;
      },
      () => false,
    );
  }
  const folder = join(chain.side, custodyStampFolder(chain.id));
  return mkdir(folder, { recursive: true, mode: 0o755 })
    .then(() => writeFile(join(folder, name), data, { flag: 'wx', mode: 0o644 }))
    .then(() => true, () => false);
}

/**
 * What: Finds the hand-over a receipt answers.
 * Why: A receipt must name exactly one open hand-over; asking the user for
 *   a line number is only needed when more than one is open.
 * Security/quality: Only open hand-overs of this very chain qualify; the
 *   reference carries the line's own hash, which the check compares.
 */
function handoverFor(chain: Chain, wanted: number | undefined): LineRef {
  const seq = wanted ?? (chain.open.length === 1 ? chain.open[0] : undefined);
  if (seq === undefined) throw new CustodyError(chain.open.length === 0 ? 'no-handover' : 'which-handover', chain.open.join(', '));
  const event = chain.events.find((e) => e.seq === seq);
  if (event === undefined || event.action !== 'handed-over' || !chain.open.includes(seq)) throw new CustodyError('no-handover', String(seq));
  return { seq, sha256: event.sha256 };
}

/**
 * What: SHA-256 (and capture identifier) of what a step produced.
 * Why: An export or redacted copy is only traceable if the chain names the
 *   exact bytes that came out.
 * Security/quality: A capture is named by its manifest hash and its own
 *   identifier, read from its manifest; a plain file by its bytes. Only
 *   regular files and capture folders/ZIPs are read.
 */
async function resultOf(request: CustodyRequest): Promise<{ resultSha256?: string; resultCaptureId?: string }> {
  if (request.resultCapture !== undefined) {
    const source = await openCapture(request.resultCapture).catch(() => undefined);
    const manifest = await source?.read(MANIFEST_NAME);
    if (manifest === undefined) throw new CustodyError('bad-result', request.resultCapture);
    const parsed = JSON.parse(new TextDecoder().decode(manifest)) as { captureId?: unknown };
    return { resultSha256: createHash('sha256').update(manifest).digest('hex'), ...(typeof parsed.captureId === 'string' ? { resultCaptureId: parsed.captureId } : {}) };
  }
  if (request.resultFile !== undefined) {
    const info = await stat(request.resultFile).catch(() => undefined);
    if (info === undefined || !info.isFile()) throw new CustodyError('bad-result', request.resultFile);
    return { resultSha256: createHash('sha256').update(await readFile(request.resultFile)).digest('hex') };
  }
  return {};
}

/**
 * What: The "device" field of a new line, if this run has a device key.
 * Why: Every place that writes a chain line names the device the same way.
 * Security/quality: The value comes from the unlocked key only.
 */
export function deviceField(): { device?: string } {
  const id = activeDevice()?.record.deviceId;
  return id === undefined ? {} : { device: id };
}

/** What appending produced. */
export interface CustodyAdded {
  readonly file: string;
  readonly event: CustodyEvent;
  readonly line: string;
  readonly stampedAt?: Date;
  readonly stampFailed?: true;
  /** Set when the capture lies in a case and the case log recorded the head. */
  readonly caseEvent?: { readonly seq: number; readonly stampedAt?: Date; readonly stampFailed?: true };
  /** Set when the capture lies in a case but its log could not be updated. */
  readonly caseFailed?: string;
  /** Set with "caseFailed" if that is only a path: what is wrong there. No advice to run the command again belongs to it, as the line is saved. */
  readonly caseFailedWhy?: 'unreadable' | 'newer-steps';
  /** Set with "caseFailed" if the log may hold the new head after all. */
  readonly caseMaybeSaved?: true;
}

/** Hook that records the chain's new head in the case around the capture. */
export type CaseHeadRecorder = (caseDir: string, captureId: string, head: LineRef, now: Date, stamp?: LineStamper) => Promise<{ readonly seq: number; readonly stampedAt?: Date; readonly stampFailed?: true } | undefined>;

/**
 * What: Checks the chain and appends one event.
 * Why: Entry point of "print-to-pdf custody".
 * Security/quality: See the module comment; captures made before chains
 *   existed get no chain afterwards (a "captured" event written today would
 *   be untrue). When the capture lies in an unencrypted case, the head is
 *   recorded there too (a failure there is reported, the event stays).
 */
export async function addCustodyEvent(capturePath: string, request: CustodyRequest, now: Date = new Date(), stamp?: LineStamper, recordHead?: CaseHeadRecorder): Promise<CustodyAdded> {
  const chain = await readChain(capturePath, true);
  const answers = request.action === 'received' ? handoverFor(chain, request.answers) : undefined;
  const result = await resultOf(request);
  const line = await nextCustodyLine(chain.lines[chain.lines.length - 1], {
    at: formatIsoWithOffset(now, localOffsetMinutes(now)),
    captureId: chain.captureId,
    action: request.action,
    ...(request.actor === undefined ? {} : { actor: request.actor }),
    ...(request.performerRole === undefined ? {} : { performerRole: request.performerRole }),
    ...(request.target === undefined ? {} : { target: request.target }),
    ...(request.note === undefined ? {} : { note: request.note }),
    ...(request.result === undefined ? {} : { result: request.result }),
    manifestSha256: chain.manifestSha256,
    ...(chain.timestampSha256 === undefined ? {} : { timestampSha256: chain.timestampSha256 }),
    ...(request.location === undefined ? {} : { location: request.location }),
    ...result,
    ...(answers === undefined ? {} : { answers }),
    ...deviceField(),
  });
  const added = JSON.parse(line) as CustodyEvent;
  // The stamp is asked for first, so in a case it goes into the same step.
  const got = stamp === undefined ? undefined : await stamp(new TextEncoder().encode(line));
  const saved = await writeChainLine(chain, added.seq, line, got, now);
  const stampedAt = saved ? got?.genTime : undefined;
  const stampFailed = stamp !== undefined && stampedAt === undefined;
  // The chain line stands; a failure to mirror it into the case log is
  // reported, never hidden.
  let caseEvent: Awaited<ReturnType<CaseHeadRecorder>>;
  let caseFailed: string | undefined;
  let caseFailedWhy: CustodyAdded['caseFailedWhy'];
  let caseMaybeSaved = false;
  if (recordHead !== undefined) {
    try {
      caseEvent = await recordHead(chain.side, chain.captureId, { seq: added.seq, sha256: added.sha256 }, now, stamp);
    } catch (error) {
      caseFailed = (error as Error).message;
      if (error instanceof CaseError && (error.reason === 'unreadable' || error.reason === 'newer-steps')) caseFailedWhy = error.reason;
      caseMaybeSaved = error instanceof CaseError && error.reason === 'maybe-saved';
    }
  }
  return {
    file: chain.file,
    event: added,
    line,
    ...(stampedAt === undefined ? {} : { stampedAt }),
    ...(stampFailed ? { stampFailed: true as const } : {}),
    ...(caseEvent === undefined ? {} : { caseEvent }),
    ...(caseFailed === undefined ? {} : { caseFailed }),
    ...(caseFailedWhy === undefined ? {} : { caseFailedWhy }),
    ...(caseMaybeSaved ? { caseMaybeSaved } : {}),
  };
}

/**
 * What: Is this folder an unencrypted case that holds the capture?
 * Why: Only then does a chain event get mirrored into the case log.
 * Security/quality: Reads only case.json and the presence of the log; the
 *   case code checks the log fully before writing.
 */
export async function isPlainCase(dir: string): Promise<boolean> {
  const info = await readPlainText(join(dir, CASE_FILE)).then((t) => JSON.parse(t) as { schema?: unknown; encrypted?: unknown }, () => undefined);
  if (info?.schema !== 'print-to-pdf/case' || info.encrypted !== undefined) return false;
  return stat(join(dir, CASE_LOG_FILE)).then((s) => s.isFile(), () => false);
}

/** A receipt for the other side of an event. */
export interface CustodyReceipt {
  readonly schema: 'print-to-pdf/custody-receipt';
  readonly schemaVersion: 1;
  readonly captureId: string;
  readonly seq: number;
  /** The new line exactly as written. */
  readonly line: string;
  /** SHA-256 of the line (what the time-stamp covers). */
  readonly lineSha256: string;
  /** SHA-256 of the whole chain up to and including the line. */
  readonly chainSha256: string;
  /** RFC 3161 answers over the line, Base64. */
  readonly timestamps: readonly string[];
}

/**
 * What: Writes a receipt file for one event.
 * Why: The other side of a hand-over keeps it as proof of what the chain
 *   said at that moment. If events are later cut from the end, the receipt
 *   shows it (the chain no longer contains the line, or its hash differs).
 * Security/quality: Contains no secrets: the line (already in the chain),
 *   hashes and public time-stamps. Written new ("wx"), never over a file.
 */
export async function writeReceipt(file: string, capturePath: string, seq: number): Promise<CustodyReceipt> {
  const chain = await readChain(capturePath);
  const line = chain.lines[seq - 1];
  if (line === undefined) throw new CustodyError('broken', String(seq));
  const stamps: string[] = [];
  for (const name of [...Array.from({ length: MAX_EVENT_STAMPS }, (_, i) => custodyStampName(seq, i + 1)), custodyLateStampName(seq)]) {
    const tsr = await chainFile(chain, name);
    if (tsr !== undefined) stamps.push(Buffer.from(tsr).toString('base64'));
  }
  const upTo = `${chain.lines.slice(0, seq).join('\n')}\n`;
  const receipt: CustodyReceipt = {
    schema: 'print-to-pdf/custody-receipt',
    schemaVersion: 1,
    captureId: chain.captureId,
    seq,
    line,
    lineSha256: createHash('sha256').update(line, 'utf8').digest('hex'),
    chainSha256: createHash('sha256').update(upTo, 'utf8').digest('hex'),
    timestamps: stamps,
  };
  await writeFile(file, `${JSON.stringify(receipt, null, 2)}\n`, { flag: 'wx', mode: 0o644 });
  return receipt;
}

/** One row of a listed chain. */
export interface CustodyRow {
  readonly event: CustodyEvent;
  /** Number of stamp files present for the event (not checked here). */
  readonly stamps: number;
}

/**
 * What: Reads a chain for a readable table.
 * Why: Hand-over records and reviews need the chain in plain view.
 * Security/quality: The chain is checked before it is shown; stamps are
 *   only counted here, "validate" checks them.
 */
export async function listCustody(capturePath: string): Promise<{ file: string; rows: CustodyRow[]; open: readonly number[] }> {
  const chain = await readChain(capturePath);
  const rows: CustodyRow[] = [];
  for (const event of chain.events) {
    let stamps = 0;
    for (const name of [...Array.from({ length: MAX_EVENT_STAMPS }, (_, i) => custodyStampName(event.seq, i + 1)), custodyLateStampName(event.seq)]) if ((await chainFile(chain, name)) !== undefined) stamps += 1;
    rows.push({ event, stamps });
  }
  return { file: chain.file, rows, open: chain.open };
}

/**
 * What: Time-stamps every event of a chain that has no stamp yet, as
 *   "<seq>.late.tsr".
 * Why: Work without network (or with --no-timestamp) leaves events
 *   unstamped; a later stamp still fixes that the line existed by then. It
 *   gets its own name because it may be later than stamps of later events,
 *   which the order check of the main stamps would refuse.
 * Security/quality: Never replaces a stamp: only events with neither a
 *   main nor a late stamp are stamped, and files are created "must not
 *   exist". One failure does not stop the others. The caller says that such
 *   a stamp is later than the event itself.
 */
export async function stampMissing(capturePath: string, stamp: LineStamper, now: Date = new Date()): Promise<{ stamped: number[]; failed: number[] }> {
  const chain = await readChain(capturePath, true);
  const stamped: number[] = [];
  const failed: number[] = [];
  for (const [i, line] of chain.lines.entries()) {
    const seq = i + 1;
    const has = async (name: string): Promise<boolean> => (await chainFile(chain, name)) !== undefined;
    if ((await has(custodyStampName(seq))) || (await has(custodyLateStampName(seq)))) continue;
    const got = await stamp(new TextEncoder().encode(line));
    const saved = got !== undefined && (await addChainFile(chain, custodyLateStampName(seq), got.response, now));
    (saved ? stamped : failed).push(seq);
  }
  return { stamped, failed };
}
