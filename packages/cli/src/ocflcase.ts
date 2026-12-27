/**
 * Commands on an unencrypted case stored in OCFL 1.1.
 *
 * What: Make a case, take captures in, append case log lines (with their
 *   time-stamps, device signatures and statements), hand-overs, roles, the
 *   device register, signing, and the checks before writing.
 * Why: The case's evidence lives in an OCFL storage root so it stays
 *   checkable with open tools; every step is one version of one object and
 *   nothing stored is ever changed.
 * Security/quality:
 *   - One step = one version: a line and everything that belongs to it
 *     (stamp, device signature, statement) appear together with one rename,
 *     so no half-written step is ever visible.
 *   - The rules of the case log, the register and the signatures are the
 *     same as for the folder layout (core caselog.ts, plainsign.ts); only
 *     where files are kept differs.
 */

import { createHash, randomUUID } from 'node:crypto';
import { lstat, mkdir, readdir, readFile, stat, writeFile } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import {
  buildCaseProof,
  CASE_FILE,
  checkCaseLog,
  checkCustody,
  custodyFileName,
  custodyStampFolder,
  deviceRegister,
  formatIsoWithOffset,
  headFiles,
  ocflDigest,
  versionName,
  versionNumber,
  isBundleFolderName,
  isDeviceId,
  SELECTORS_FILE,
  localOffsetMinutes,
  MAX_EVENT_STAMPS,
  nextCaseLine,
  nextCustodyLine,
  roleHints,
  TIMESTAMP_NAME,
  TOOL_NAME,
  TOOL_VERSION,
  type CaseEvent,
  type CaseMember,
  type CaseProof,
  type CustodyEvent,
  type LineRef,
  type PerformerRole,
} from '@print-to-pdf/core';
import { CaseError, checkCase, deviceInput, deviceReport, type GuardResult, onlyDeviceFindings, readCase, memberOf, keyholderPreflight, pinHolderLine, plainPinId, pinLocations, proveRegister, refuseLostKey, registerProof, type RegisterProof, registerSeqs, transferInput, who, type CaseCheck, type CaseFields, type DeviceOptions } from './case.ts';
import { type CaseTargetClaim, INCOMPLETE_MARK, type MarkerState, MOVE_PREFIX, type MoveFs, NODE_MOVE_FS, placeCase } from './caseplace.ts';
import { continuesPin, countingPin, fingerprintOf, normaliseFingerprint, pinAt, readPin, writePin } from './casesign.ts';
import { CASE_README, CaseStore, chainLinePath, deviceFiles, isCaptureObjectPath, isLogObjectPath, logLinePath, OCFL_LAYOUT, objectId, stampFiles } from './casestore.ts';
import { checkFolder, lineDeviceProblem, type SignedLine } from './check.ts';
import { deviceField, type LineStamper } from './custody.ts';
import { activeDevice, CASE_SIGNATURE_FOLDER, deviceFingerprint } from './device.ts';
import { checkStorageRoot, initStorageRoot, OCFL_FOLDER, readHeadFile } from './ocfl.ts';
import { verifyTimeStamp } from './timestamp.ts';
import { checkPlainSignatures, createPlainSigningKey, hasSigningField, hasStatementFor, lineNonce, MIN_SIGNING_PASSPHRASE, openPlainSigningKey, PLAIN_SIGNING_FILE, PlainSignError, plainSigningOf, statementBytes, statementFits } from './plainsign.ts';
import type { TrustedLists } from './trustedlist.ts';

// Placing a case is shared with the encrypted cases (see caseplace.ts).
export { type CaseTargetClaim, checkCaseTarget, claimCaseTarget, INCOMPLETE_MARK, keepMarker, type MarkerState, type MoveFs, NODE_MOVE_FS, releaseCaseTarget, releaseCaseTargetSync, SYSTEM_ENTRIES } from './caseplace.ts';

/**
 * What: Current time as ISO 8601 with offset.
 * Why: Case log lines carry local time with its offset.
 * Security/quality: Pure.
 */
function iso(now: Date): string {
  return formatIsoWithOffset(now, localOffsetMinutes(now));
}

/** What appending a case log line gave. */
export interface LineAdded {
  readonly event: CaseEvent;
  readonly stampedAt?: Date;
  readonly stampFailed?: true;
}

/** The state of a case stored in OCFL, read once. */
export interface OcflCaseState {
  readonly store: CaseStore;
  readonly caseJson: Uint8Array;
  readonly title?: string;
  readonly lines: string[];
  readonly events: readonly CaseEvent[];
  readonly members: CaseMember[];
  /** Logical paths of the log object's head, and a digest-checked reader. */
  readonly logNames: readonly string[];
  /** Version of the log object this state was read at (moves on with each line written through it). */
  readonly cursor: { head: string | null };
  readonly readLog: (path: string) => Promise<Uint8Array | undefined>;
}

/**
 * What: Reads a case stored in OCFL: case.json, the case log (checked) and
 *   the members. A case marked ".incomplete", or a working folder of a
 *   move or an opening, is refused ("incomplete"); only the run that builds
 *   it passes `building` to read it on the way.
 * Why: Every command starts from a known-good state, and a case that was
 *   not written completely must never be taken for a whole one.
 * Security/quality: A damaged log refuses the command (nothing is added to
 *   it); every file read is digest-checked by the store; the refusal of
 *   incomplete cases applies to reading and writing alike.
 */
export async function readOcflCase(dir: string, options: { readonly building?: boolean } = {}): Promise<OcflCaseState> {
  // A case still being written (or left by a run cut short, also its
  // working folder) is never read as if it were whole; only the run that
  // builds it reads it on the way.
  if (options.building !== true && (basename(resolve(dir)).startsWith(MOVE_PREFIX) || (await stat(join(dir, INCOMPLETE_MARK)).then(() => true, () => false)))) throw new CaseError('incomplete', dir);
  let store: CaseStore;
  try {
    store = await CaseStore.open(dir);
  } catch {
    throw new CaseError('not-a-case', join(dir, CASE_FILE));
  }
  const caseJson = new Uint8Array(await readFile(join(dir, CASE_FILE)));
  const title = (JSON.parse(new TextDecoder().decode(caseJson)) as { title?: unknown }).title;
  let log: Awaited<ReturnType<CaseStore['log']>>;
  try {
    log = await store.log();
  } catch (error) {
    throw new CaseError('broken', (error as Error).message);
  }
  const check = await checkCaseLog(log.lines.join('\n'), store.info.caseId);
  if (log.lines.length > 0 && !check.ok) throw new CaseError('broken', check.problem ?? 'broken');
  return { store, caseJson, ...(typeof title === 'string' ? { title } : {}), lines: log.lines, events: check.events, members: [...check.members], logNames: log.names, readLog: log.read, cursor: { head: log.head } };
}

/**
 * What: Appends one case log line as one version of the log object, with
 *   its time-stamp, device signature and, for key-holder lines or when
 *   asked, a signed statement.
 * Why: The one way lines are added to a case stored in OCFL.
 * Security/quality:
 *   - A device the case has revoked writes nothing more into it.
 *   - The stamp is asked for before anything is written; if no authority
 *     answers, the line is written without and the caller says so.
 *   - Key-holder lines carry a random value and a statement made for
 *     exactly that line ("keyholder-line").
 */
export async function appendOcflLine(state: OcflCaseState, input: CaseFields, now: Date, stamp?: LineStamper, sign?: { readonly secretKey: string; readonly purpose: 'keyholder-line' | 'state' }): Promise<LineAdded> {
  const device = activeDevice()?.record.deviceId;
  if (device !== undefined && deviceRegister(state.events).devices.get(device)?.revoked !== undefined) throw new CaseError('bad-device', `${device} is revoked in this case`);
  await assertNoStorageOddities(state);
  const next = await nextCaseLine(state.lines[state.lines.length - 1], state.members, {
    ...input,
    ...(device === undefined ? {} : { device }),
    ...(sign?.purpose === 'keyholder-line' ? { nonce: lineNonce() } : {}),
    at: iso(now),
    caseId: state.store.info.caseId,
  });
  const event = JSON.parse(next.line) as CaseEvent;
  const files = new Map<string, Uint8Array>([[logLinePath(event.seq), new TextEncoder().encode(`${next.line}\n`)]]);
  for (const [k, v] of deviceFiles('device-signatures/', event.seq, next.line)) files.set(k, v);
  if (sign !== undefined) files.set(`signatures/${event.seq}.json`, statementBytes(state.store.info.caseId, [...state.lines, next.line], state.caseJson, sign.secretKey, iso(now), sign.purpose));
  const got = stamp === undefined ? undefined : await stamp(new TextEncoder().encode(next.line));
  for (const [k, v] of stampFiles('stamps/', event.seq, got)) files.set(k, v);
  // The log must still be where this state read it: another run that
  // wrote in between makes this step fail instead of replacing its line.
  await state.store.commitLog(files, now, state.cursor.head);
  state.cursor.head = nextHead(state.cursor.head);
  state.lines.push(next.line);
  return { event, ...(got === undefined ? (stamp === undefined ? {} : { stampFailed: true as const }) : { stampedAt: got.genTime }) };
}

/**
 * What: The version name after a given head ("v1" after none).
 * Why: A state that wrote a line knows the log's new head without reading.
 * Security/quality: Pure.
 */
function nextHead(head: string | null): string {
  return versionName((head === null ? 0 : (versionNumber(head) ?? 0)) + 1);
}

/** The fixed explanation written next to the storage root. */
export const CASE_README_TEXT = [
  'print-to-pdf – Akte / case file',
  '',
  'DE: Dieser Ordner ist eine Akte von print-to-pdf. Alle Belege und das Akten-Protokoll liegen in "ocfl/",',
  'einer Ablage nach OCFL 1.1 (https://ocfl.io/1.1/spec/), Layout 0003-hash-and-id-n-tuple-storage-layout.',
  'Prüfen ohne print-to-pdf: (1) "ocfl/" mit einem OCFL-Prüfprogramm (z. B. ocfl-py oder rocfl) prüfen;',
  '(2) das Protokoll-Objekt (Kennung "logObject" in case.json) enthält je Zeile "log/<n>.jsonl";',
  'jede Zeile nennt die SHA-256 der vorigen; Zeitstempel "stamps/<n>.tsr" mit "openssl ts -verify" prüfen;',
  '(3) jedes Beleg-Objekt (Kennung urn:uuid:<captureId>) enthält den Beleg-Ordner unverändert, dessen',
  '"manifest.json" die SHA-256 aller Dateien nennt, und die Verwahrkette als "custody/<n>.json".',
  'Nichts in "ocfl/" wird je geändert; jeder Schritt ist eine neue Version.',
  '',
  'EN: This folder is a print-to-pdf case. All captures and the case log are kept in "ocfl/", a storage',
  'root after OCFL 1.1 (https://ocfl.io/1.1/spec/), layout 0003-hash-and-id-n-tuple-storage-layout.',
  'Checking without print-to-pdf: (1) check "ocfl/" with an OCFL validator (for example ocfl-py or rocfl);',
  '(2) the log object (identifier "logObject" in case.json) holds one line per "log/<n>.jsonl"; each line',
  'names the SHA-256 of the one before; check time-stamps "stamps/<n>.tsr" with "openssl ts -verify";',
  '(3) each capture object (identifier urn:uuid:<captureId>) holds the capture folder unchanged, whose',
  '"manifest.json" names the SHA-256 of every file, and the chain of custody as "custody/<n>.json".',
  'Nothing in "ocfl/" is ever changed; every step is a new version.',
  '',
].join('\n');

/**
 * What: Opens a new case stored in OCFL in an empty or new folder.
 * Why: "case init".
 * Security/quality: The folder must be empty. With a signing passphrase
 *   the case gets its key first, and the first line is confirmed by a
 *   statement in the same version; the pin of this device is set.
 */
export async function initOcflCase(dir: string, options: { title?: string; actor?: string; performerRole?: PerformerRole; now?: Date; stamp?: LineStamper; signingPassphrase?: string; env?: NodeJS.ProcessEnv } = {}): Promise<{ caseId: string; fingerprint?: string } & LineAdded> {
  await mkdir(dir, { recursive: true });
  if ((await readdir(dir)).some((n) => !n.startsWith('.'))) throw new CaseError('exists', dir);
  if (options.signingPassphrase !== undefined && [...options.signingPassphrase].length < MIN_SIGNING_PASSPHRASE) throw new PlainSignError('weak-passphrase', String(MIN_SIGNING_PASSPHRASE));
  const now = options.now ?? new Date();
  const title = options.title?.trim().slice(0, 200);
  const caseId = randomUUID();
  const info = {
    schema: 'print-to-pdf/case',
    schemaVersion: 1,
    caseId,
    ...(title === undefined || title === '' ? {} : { title }),
    createdAt: iso(now),
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    layout: OCFL_LAYOUT,
    logObject: randomUUID(),
  };
  await writeFile(join(dir, CASE_FILE), `${JSON.stringify(info, null, 2)}\n`, { flag: 'wx', mode: 0o644 });
  await writeFile(join(dir, CASE_README), CASE_README_TEXT, { flag: 'wx', mode: 0o644 });
  await initStorageRoot(join(dir, OCFL_FOLDER));
  const key = options.signingPassphrase === undefined ? undefined : await createPlainSigningKey(dir, caseId, options.signingPassphrase);
  const state = await readOcflCase(dir);
  const done = await appendOcflLine(state, { action: 'opened', ...who(options) }, now, options.stamp, key === undefined ? undefined : { secretKey: key.secretKey, purpose: 'state' });
  if (key !== undefined) await writePin(plainPinId(caseId), await pinLocations(dir), pinAt(key.fingerprint, state.lines, true), options.env ?? process.env, true);
  return { caseId, ...done, ...(key === undefined ? {} : { fingerprint: key.fingerprint }) };
}

/** Names allowed in a capture's stamp folder ("<id>_custody/"). */
const SIDE_STAMP_NAME = /^([1-9][0-9]{0,8})(\.[2-9])?\.tsr$|^([1-9][0-9]{0,8})\.late\.tsr$|^([1-9][0-9]{0,8})\.dsig$|^device-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json$/u;

/**
 * What: Reads every file of a capture folder (and the files next to it
 *   that belong to it) as logical paths for its object.
 * Why: Taking a capture into a case stores it unchanged.
 * Security/quality: Plain files only (a link or other kind stops it);
 *   side files only by their fixed names.
 */
async function captureFiles(capture: string, withPrivateRecord: boolean): Promise<{ files: Map<string, Uint8Array>; chain?: string; privateLeft: boolean }> {
  const name = basename(capture);
  const side = dirname(capture);
  const files = new Map<string, Uint8Array>();
  const walk = async (dir: string, rel: string): Promise<void> => {
    for (const entry of (await readdir(dir)).sort()) {
      if (entry.startsWith('.')) continue;
      const full = join(dir, entry);
      const info = await lstat(full);
      if (info.isDirectory()) await walk(full, `${rel}/${entry}`);
      else if (info.isFile()) files.set(`${rel}/${entry}`, new Uint8Array(await readFile(full)));
      else throw new CaseError('bad-capture', full);
    }
  };
  await walk(capture, name);
  const chain = await readFile(join(side, custodyFileName(name)), 'utf8').catch(() => undefined);
  for (const entry of await readdir(join(side, custodyStampFolder(name))).catch(() => [] as string[])) {
    if (!SIDE_STAMP_NAME.test(entry)) continue;
    const full = join(side, custodyStampFolder(name), entry);
    if ((await lstat(full)).isFile()) files.set(`custody/${entry}`, new Uint8Array(await readFile(full)));
  }
  const privatePath = join(side, `${name}_private.json`);
  const hasPrivate = await stat(privatePath).then((s) => s.isFile(), () => false);
  if (withPrivateRecord && hasPrivate) files.set(`${name}_private.json`, new Uint8Array(await readFile(privatePath)));
  return { files, ...(chain === undefined ? {} : { chain }), privateLeft: hasPrivate && !withPrivateRecord };
}

/**
 * What: Takes out of a capture's files the stamps and signatures of its
 *   side folder that belong to no line of its chain (the number is higher
 *   than the chain's length) and returns their names in the side folder.
 * Why: A run stopped after signing or stamping a chain line but before
 *   writing it leaves such a file; stored in the case it would fit no line
 *   (and, OCFL being add-only, block the case for good) or later look as if
 *   it belonged to a line written after it.
 * Security/quality: Called with the chain's own length, before any line
 *   this tool adds (such as "copied"), so a leftover can never be taken for
 *   the stamp or signature of a new line; the files stay where they are in
 *   the source and the caller names them to the user.
 */
function setAsideChainLeftovers(files: Map<string, Uint8Array>, folder: string, chainLines: readonly string[]): string[] {
  const aside: string[] = [];
  for (const name of [...files.keys()]) {
    if (!name.startsWith('custody/') || /^custody\/[1-9][0-9]{0,8}\.json$/u.test(name)) continue;
    if (!unusedChainFile(name.slice('custody/'.length), chainLines)) continue;
    files.delete(name);
    aside.push(`${custodyStampFolder(folder)}/${name.slice('custody/'.length)}`);
  }
  return aside.sort();
}

/**
 * What: The device a case log or chain line names, if any.
 * Why: A device signature or device record belongs only to lines that
 *   name a device.
 * Security/quality: A line that does not parse names no device.
 */
function deviceOfLine(line: string | undefined): string | undefined {
  if (line === undefined) return undefined;
  try {
    const device = (JSON.parse(line) as { device?: unknown }).device;
    return typeof device === 'string' ? device : undefined;
  } catch {
    return undefined;
  }
}

/**
 * What: Tells whether a stamp, device signature or device record next to a
 *   chain (name without the "custody/" folder) belongs to no line of it:
 *   a number past the chain's end, a device signature for a line that names
 *   no device, or a device record no line names.
 * Why: Such a file is never read by any check, so it would travel along
 *   unseen, or later look as if it belonged to a line written after it.
 * Security/quality: Stamps of an existing line (main, further, late) are
 *   that line's; only the shape the chain can use counts at all.
 */
function unusedChainFile(name: string, chainLines: readonly string[]): boolean {
  const n = /^([1-9][0-9]{0,8})\.(?:[2-9]\.tsr|late\.tsr|tsr|dsig)$/u.exec(name)?.[1];
  if (n !== undefined) return Number(n) > chainLines.length || (name.endsWith('.dsig') && deviceOfLine(chainLines[Number(n) - 1]) === undefined);
  const record = /^device-(.+)\.json$/u.exec(name)?.[1];
  return record !== undefined && !chainLines.some((l) => deviceOfLine(l) === record);
}

/**
 * What: Takes a capture folder into a case stored in OCFL as a new object:
 *   its files unchanged, its chain of custody line by line, and, when
 *   copying, the chain continued with "copied" to this case. Then the case
 *   log records "added" with the chain's head.
 * Why: "case add" (copy) and saving with --case (the capture was made for
 *   this case).
 * Security/quality: The capture must pass the full check; a capture
 *   already in the case is refused; the chain must belong to the capture
 *   and be intact to be continued (else it is taken as it is and the caller
 *   says so); stamps and signatures of the side folder that fit no chain
 *   line are not taken (setAsideChainLeftovers) and are returned for the
 *   caller to name; the original folder is left as it was.
 */
export async function importCapture(dir: string, capture: string, options: { copied: boolean; actor?: string; performerRole?: PerformerRole; note?: string; now?: Date; stamp?: LineStamper; lists?: TrustedLists; withPrivateRecord?: boolean }): Promise<LineAdded & { privateRecordLeft?: true; chainNotContinued?: 'none' | 'broken'; copiedStampFailed?: number; setAside?: readonly string[] }> {
  const state = await readOcflCase(dir);
  if (!(await stat(capture).then((s) => s.isDirectory(), () => false)) || !isBundleFolderName(basename(capture))) throw new CaseError('bad-capture', capture);
  const result = await checkFolder(capture, undefined, options.lists);
  if (!result.ok) throw new CaseError('bad-capture', capture);
  const member = await memberOf(capture);
  if (state.members.some((m) => m.captureId === member.captureId)) throw new CaseError('duplicate', member.captureId);
  if (state.members.some((m) => m.folder === member.folder)) throw new CaseError('duplicate', member.folder);
  const now = options.now ?? new Date();
  const stored = await state.store.captureInventory(member.captureId);
  const taken = await captureFiles(capture, options.withPrivateRecord === true);
  if (stored !== undefined) {
    // Stored before but not a member (a run stopped between storing and
    // the log line, or the capture was removed): taken in again only if
    // the stored folder is exactly this one; the stored chain stays.
    const head = headFiles(stored);
    const storedFolder = [...head.keys()].filter((p) => p.startsWith(`${member.folder}/`));
    const same = storedFolder.length === [...taken.files.keys()].filter((p) => p.startsWith(`${member.folder}/`)).length && (await Promise.all(storedFolder.map(async (p) => taken.files.get(p) !== undefined && (await ocflDigest(taken.files.get(p) as Uint8Array)) === head.get(p)?.digest))).every(Boolean);
    if (!same) throw new CaseError('duplicate', `${member.captureId} (stored before with other content)`);
    const lines = await state.store.chain(member.captureId);
    const chainCheck = lines.length === 0 ? undefined : await checkCustody(`${lines.join('\n')}\n`, { captureId: member.captureId });
    const last = chainCheck?.ok === true ? chainCheck.events[chainCheck.events.length - 1] : undefined;
    const again = await appendOcflLine(state, { action: 'added', member, ...who(options), ...(options.note === undefined ? {} : { note: options.note }), ...(last === undefined ? {} : { custodyHead: { seq: last.seq, sha256: last.sha256 } }) }, now, options.stamp);
    return { ...again, ...(last === undefined ? { chainNotContinued: lines.length === 0 ? ('none' as const) : ('broken' as const) } : {}) };
  }
  const files = taken.files;
  let head: LineRef | undefined;
  let chainNotContinued: 'none' | 'broken' | undefined;
  let copiedStampFailed: number | undefined;
  const chainLines = taken.chain === undefined ? [] : taken.chain.split('\n').filter((l) => l !== '');
  const setAside = setAsideChainLeftovers(files, member.folder, chainLines);
  if (taken.chain === undefined) chainNotContinued = options.copied ? 'none' : undefined;
  else {
    const check = await checkCustody(taken.chain, { captureId: member.captureId });
    const lines = chainLines;
    for (const [i, line] of lines.entries()) files.set(chainLinePath(i + 1), new TextEncoder().encode(`${line}\n`));
    if (!check.ok) chainNotContinued = 'broken';
    else {
      const last = check.events[check.events.length - 1] as CustodyEvent;
      head = { seq: last.seq, sha256: last.sha256 };
      if (options.copied) {
        const tsr = files.get(`${member.folder}/${TIMESTAMP_NAME}`);
        const line = await nextCustodyLine(lines[lines.length - 1], {
          at: iso(now),
          captureId: member.captureId,
          action: 'copied',
          ...who(options),
          target: `case ${state.store.info.caseId}`,
          manifestSha256: member.manifestSha256,
          ...(tsr === undefined ? {} : { timestampSha256: createHash('sha256').update(tsr).digest('hex') }),
          resultSha256: member.manifestSha256,
          ...deviceField(),
        });
        const event = JSON.parse(line) as CustodyEvent;
        files.set(chainLinePath(event.seq), new TextEncoder().encode(`${line}\n`));
        for (const [k, v] of deviceFiles('custody/', event.seq, line)) files.set(k, v);
        const got = options.stamp === undefined ? undefined : await options.stamp(new TextEncoder().encode(line));
        for (const [k, v] of stampFiles('custody/', event.seq, got)) files.set(k, v);
        if (options.stamp !== undefined && got === undefined) copiedStampFailed = event.seq;
        head = { seq: event.seq, sha256: event.sha256 };
      }
    }
  }
  await assertNoStorageOddities(state);
  await state.store.commitCapture(member.captureId, files, now, null);
  const added = await appendOcflLine(state, { action: 'added', member, ...who(options), ...(options.note === undefined ? {} : { note: options.note }), ...(head === undefined ? {} : { custodyHead: head }) }, now, options.stamp);
  return {
    ...added,
    ...(taken.privateLeft && options.copied ? { privateRecordLeft: true as const } : {}),
    ...(chainNotContinued === undefined ? {} : { chainNotContinued }),
    ...(copiedStampFailed === undefined ? {} : { copiedStampFailed }),
    ...(setAside.length === 0 ? {} : { setAside }),
  };
}

/**
 * What: Records a hand-over of the whole case, its receipt, or a role
 *   change in a case stored in OCFL.
 * Why: Same as for the folder layout (see transferInput).
 * Security/quality: See transferInput and appendOcflLine.
 */
export async function ocflTransfer(dir: string, action: 'handed-over' | 'received' | 'role-assigned' | 'role-revoked', options: { actor?: string; performerRole?: PerformerRole; note?: string; target?: string; location?: string; answers?: number; now?: Date; stamp?: LineStamper }): Promise<LineAdded> {
  const state = await readOcflCase(dir);
  return appendOcflLine(state, await transferInput({ caseId: state.store.info.caseId, lines: state.lines, events: state.events }, action, options), options.now ?? new Date(), options.stamp);
}

/**
 * What: Records that a capture leaves the case, or a note.
 * Why: "case remove" and "case note".
 * Security/quality: Nothing in the storage is removed (OCFL): the capture's
 *   object stays, the log says it left; the check then expects that.
 */
export async function ocflRemoveOrNote(dir: string, action: 'removed' | 'note', options: { which?: string; actor?: string; performerRole?: PerformerRole; note?: string; now?: Date; stamp?: LineStamper }): Promise<LineAdded> {
  const state = await readOcflCase(dir);
  let member: CaseMember | undefined;
  if (action === 'removed') {
    member = state.members.find((m) => m.captureId === options.which || m.folder === options.which);
    if (member === undefined) throw new CaseError('not-found', options.which ?? '');
  }
  return appendOcflLine(state, { action, ...(member === undefined ? {} : { member }), ...who(options), ...(options.note === undefined ? {} : { note: options.note }) }, options.now ?? new Date(), options.stamp);
}

/**
 * What: Checks a signed case before a key holder signs anything in it.
 * Why: Signing over a forged register line or a rolled-back log would make
 *   it look clean.
 * Security/quality: Refuses on any signature problem and when the log does
 *   not continue this device's pin.
 */
async function preflight(state: OcflCaseState, env: NodeJS.ProcessEnv): Promise<void> {
  const sig = await checkPlainSignatures(statementSource(state), state.store.info.caseId, state.lines, state.caseJson, registerSeqs(state.events), { stored: true });
  if (sig.problems.length > 0) throw new CaseError('broken', sig.problems.join('; '));
  const pin = (await readPin(plainPinId(state.store.info.caseId), await pinLocations(state.store.dir), env)).pin;
  if (pin !== undefined && (pin.fingerprint !== sig.fingerprint || !continuesPin(pin, state.lines))) throw new CaseError('broken', 'the case does not continue the state this device saw last (rolled back, replaced or other key)');
}

/**
 * What: The statements of a case stored in OCFL, as a statement source.
 * Why: The signature check reads statements the same way from both
 *   layouts.
 * Security/quality: Only "signatures/<name>" of the log object's head,
 *   read digest-checked.
 */
export function statementSource(state: Pick<OcflCaseState, 'logNames' | 'readLog'>): { names: () => Promise<string[]>; read: (name: string) => Promise<Uint8Array | undefined> } {
  return {
    names: () => Promise.resolve(state.logNames.filter((n) => n.startsWith('signatures/')).map((n) => n.slice('signatures/'.length)).filter((n) => !n.includes('/'))),
    read: (name) => state.readLog(`signatures/${name}`),
  };
}

/**
 * What: Registers a device in a case stored in OCFL, or revokes one.
 * Why: "case device … add|revoke".
 * Security/quality: Key-holder lines (see deviceInput and appendOcflLine);
 *   checked before signing (preflight). The new state becomes this
 *   device's pin (see pinHolderLine).
 */
export async function ocflDevice(dir: string, action: 'add' | 'revoke', options: DeviceOptions & { passphrase: string; now?: Date; stamp?: LineStamper; env?: NodeJS.ProcessEnv }): Promise<LineAdded & { fingerprint?: string; pinFailed?: string }> {
  const state = await readOcflCase(dir);
  const secretKey = await openPlainSigningKey(dir, state.store.info.caseId, state.caseJson, options.passphrase);
  await preflight(state, options.env ?? process.env);
  const { input, fingerprint } = deviceInput(state.events, action, options);
  const done = await appendOcflLine(state, input, options.now ?? new Date(), options.stamp, { secretKey, purpose: 'keyholder-line' });
  const pinned = await pinHolderLine(dir, state.store.info.caseId, state.caseJson, state.lines, options.env ?? process.env);
  return { ...done, ...pinned, ...(fingerprint === undefined ? {} : { fingerprint }) };
}

/**
 * What: Signs the current state of a case stored in OCFL, giving it a
 *   signing key first if it has none.
 * Why: "case sign" on an unencrypted case.
 * Security/quality: As for the folder layout: never over problems or a
 *   state that does not continue the pin; a new key is refused while the
 *   case has register lines or when this device knows it as signed; the
 *   statement is one version of the log object holding only that
 *   statement.
 */
export async function ocflSign(dir: string, passphrase: string, now: Date = new Date(), env: NodeJS.ProcessEnv = process.env): Promise<{ fingerprint: string; seq: number; created: boolean }> {
  let state = await readOcflCase(dir);
  let secretKey: string;
  let created = false;
  if (plainSigningOf(state.caseJson) === undefined) {
    if (hasSigningField(state.caseJson)) throw new PlainSignError('damaged', join(dir, CASE_FILE));
    await refuseLostKey(state.store.info.caseId, env);
    if (state.events.some((e) => e.action === 'device-added' || e.action === 'device-revoked')) throw new CaseError('broken', 'the case has device register lines without a signing key; only the case they came from can confirm them');
    secretKey = (await createPlainSigningKey(dir, state.store.info.caseId, passphrase)).secretKey;
    created = true;
    state = await readOcflCase(dir);
  } else {
    secretKey = await openPlainSigningKey(dir, state.store.info.caseId, state.caseJson, passphrase);
    await preflight(state, env);
  }
  const signing = plainSigningOf(state.caseJson) as NonNullable<ReturnType<typeof plainSigningOf>>;
  if (!(await hasStatementFor(statementSource(state), state.store.info.caseId, state.lines, signing.publicKey))) {
    await assertNoStorageOddities(state);
    await state.store.commitLog(new Map([[`signatures/${state.lines.length}.json`, statementBytes(state.store.info.caseId, state.lines, state.caseJson, secretKey, iso(now), 'state')]]), now, state.cursor.head);
  }
  const fingerprint = fingerprintOf(state.store.info.caseId, signing);
  await writePin(plainPinId(state.store.info.caseId), await pinLocations(dir), pinAt(fingerprint, state.lines, true), env);
  return { fingerprint, seq: state.lines.length, created };
}

/**
 * What: Checks a case stored in OCFL before this device writes into it.
 * Why: Same protection as guardPlainCase for the folder layout.
 * Security/quality: See guardPlainCase.
 */
export async function guardOcflCase(dir: string, options: { expectedFingerprint?: string; replacePin?: boolean; highRisk?: boolean; env?: NodeJS.ProcessEnv; copyOf?: string; compareOnly?: boolean } = {}): Promise<GuardResult> {
  const env = options.env ?? process.env;
  const state = await readOcflCase(dir);
  const locations = await pinLocations(options.copyOf ?? dir);
  const known = await readPin(plainPinId(state.store.info.caseId), locations, env);
  const given = options.expectedFingerprint === undefined ? undefined : normaliseFingerprint(options.expectedFingerprint);
  let later: Pick<GuardResult, 'remember'> = {};
  if (options.replacePin === true && given === undefined) throw new CaseError('broken', 'a new pin needs the case fingerprint (--case-fingerprint)');
  if (plainSigningOf(state.caseJson) === undefined) {
    if (hasSigningField(state.caseJson)) throw new CaseError('broken', 'case.json names a signing key of the wrong form');
    if (given !== undefined) throw new CaseError('broken', 'a case fingerprint was given, but the case has no signing key');
    if (known.pin !== undefined) throw new CaseError('broken', 'this device knows the case as signed, but it has no signing key now');
  } else {
    const sig = await checkPlainSignatures(statementSource(state), state.store.info.caseId, state.lines, state.caseJson, registerSeqs(state.events), { stored: true });
    if (sig.problems.length > 0) throw new CaseError('broken', sig.problems.join('; '));
    const fingerprint = sig.fingerprint as string;
    if (given !== undefined && given !== fingerprint) throw new CaseError('broken', `fingerprint ${fingerprint}, expected ${given}`);
    const pin = countingPin(known.pin, given, options.replacePin);
    if (pin !== undefined && pin.fingerprint !== fingerprint) throw new CaseError('broken', `fingerprint ${fingerprint}, pinned ${pin.fingerprint}`);
    if (pin !== undefined && !continuesPin(pin, state.lines)) throw new CaseError('broken', 'the case log was rolled back or replaced since this device last saw it');
    if (pin === undefined && given === undefined && options.highRisk === true) throw new CaseError('broken', 'at this protection level the case fingerprint must be given (--case-fingerprint)');
    const remember = (): Promise<void> => writePin(plainPinId(state.store.info.caseId), locations, pinAt(fingerprint, state.lines, given !== undefined), env, options.replacePin === true && pin === undefined);
    if (options.compareOnly === true) later = { remember };
    else await remember();
  }
  const device = activeDevice()?.record.deviceId;
  if (device === undefined) return later;
  const entry = deviceRegister(state.events).devices.get(device);
  if (entry?.revoked !== undefined) throw new CaseError('bad-device', `${device} is revoked in this case`);
  if (entry === undefined) {
    if (options.highRisk === true) throw new CaseError('bad-device', `${device} is not registered in this case`);
    return { ...later, unregistered: true };
  }
  return later;
}

/**
 * What: proveRegister for a case stored in OCFL. Without register lines
 *   there is nothing to confirm; the proof then only names the lines.
 * Why: The copy written out for encrypting leaves the signing key and the
 *   statements out, so the confirmation must be found on the stored case.
 * Security/quality: See proveRegister. The proof names the lines checked,
 *   so a copy with other lines is refused.
 */
export async function proveOcflRegister(dir: string, anchor: { readonly caseFingerprint?: string; readonly replacePin?: boolean }, env: NodeJS.ProcessEnv): Promise<RegisterProof> {
  const state = await readOcflCase(dir);
  const caseId = state.store.info.caseId;
  const register = registerSeqs(state.events);
  if (register.length === 0) return registerProof(caseId, state.lines);
  const signatures = await checkPlainSignatures(statementSource(state), caseId, state.lines, state.caseJson, register, { stored: true });
  return proveRegister({ caseId, lines: state.lines, events: state.events, signatures }, anchor, env);
}

/**
 * What: Files in the case's objects that this tool would not have written
 *   there: paths outside the allow-lists ("strange"), and files that
 *   belong to no line ("orphans"): stamps, signatures, statements or chain
 *   files for a line that does not exist, device signatures for a line that
 *   names no device, device records no line names, statements in a case
 *   without a signing key and statements that do not fit the line they
 *   name – in the case log and in each capture's chain.
 * Why: Such a file is read by no check, so it would travel along unseen,
 *   and once later lines are written it could look as if it belonged to
 *   one of them.
 * Security/quality: Read-only, from the heads' inventories and the lines
 *   (chains and statements are read from storage; a statement's signature
 *   is checked, which takes milliseconds); no other file content is read,
 *   so it is cheap enough to run before every write.
 */
export async function storageOddities(state: OcflCaseState): Promise<{ strange: string[]; orphans: string[] }> {
  const strange: string[] = [];
  const orphans: string[] = [];
  for (const name of state.logNames) if (!isLogObjectPath(name)) strange.push(`case log: ${name}`);
  const signing = plainSigningOf(state.caseJson);
  for (const name of state.logNames) {
    const n = /^(?:log|stamps|device-signatures|signatures)\/([1-9][0-9]{0,8})[.]/u.exec(name)?.[1];
    const line = n === undefined ? undefined : state.lines[Number(n) - 1];
    // A number past the log's end; a device signature for a line that names
    // no device; a statement in a case without a signing key, or one that
    // does not fit the existing line it names (in OCFL a statement is
    // written with its line, so no stopped run leaves one); a device record
    // no line names.
    const record = /^device-signatures\/device-(.+)\.json$/u.exec(name)?.[1];
    const statementSeq = /^signatures\/([1-9][0-9]{0,8})\.json$/u.exec(name)?.[1];
    if (
      (n !== undefined && Number(n) > state.lines.length) ||
      (n !== undefined && name.startsWith('device-signatures/') && deviceOfLine(line) === undefined) ||
      (name.startsWith('signatures/') && signing === undefined) ||
      (statementSeq !== undefined && line !== undefined && signing !== undefined && !(await statementFits(await state.readLog(name), state.store.info.caseId, Number(statementSeq), line, signing.publicKey))) ||
      (record !== undefined && !state.lines.some((l) => deviceOfLine(l) === record))
    )
      orphans.push(`case log: ${name}`);
  }
  const folderOf = new Map<string, string>();
  for (const e of state.events) if (e.action === 'added' && e.captureId !== undefined && e.folder !== undefined) folderOf.set(e.captureId, e.folder);
  for (const [captureId, folder] of folderOf) {
    const names = await state.store.captureNames(captureId).catch(() => [] as string[]);
    for (const name of names) if (!isCaptureObjectPath(name, folder)) strange.push(`${folder}: ${name}`);
    // Chain lines are custody/<n>.json; their stamps, signatures and
    // device records must belong to a line the chain has (unusedChainFile).
    const chain = await state.store.chain(captureId).catch(() => [] as string[]);
    for (const name of names) {
      if (!name.startsWith('custody/')) continue;
      const n = /^custody\/([1-9][0-9]{0,8})\.json$/u.exec(name)?.[1];
      if (n !== undefined ? Number(n) > chain.length : unusedChainFile(name.slice('custody/'.length), chain)) orphans.push(`${folder}: ${name}`);
    }
  }
  return { strange, orphans };
}

/**
 * What: Refuses to write into a case while its storage has files this tool
 *   would not have written (see storageOddities).
 * Why: A later line could otherwise make a planted file look as if it
 *   belonged to it, and the case would then check as intact.
 * Security/quality: Called before every write to the log or a capture's
 *   chain; the user sees the finding with "case check". It looks at the
 *   inventories only: a file on disk that no inventory lists is never read
 *   as part of the case (case check reports it), so it does not block.
 */
export async function assertNoStorageOddities(state: OcflCaseState): Promise<void> {
  const { strange, orphans } = await storageOddities(state);
  if (strange.length + orphans.length > 0) throw new CaseError('storage-findings', [...strange, ...orphans].join(', '));
}

/**
 * What: Checks a whole case stored in OCFL: the storage root as OCFL, the
 *   case log (chain, members, root), its stamps and device signatures,
 *   every member with the full capture check, the chains against the heads
 *   the log names, roles, devices and signatures.
 * Why: "case check": one answer to "is this case complete and unchanged?".
 * Security/quality: Objects in the storage that the log never took in are
 *   reported ("unlisted"); members whose object is missing or whose
 *   manifest differs are reported; removed captures keep their object
 *   (nothing is ever deleted) and are not expected among the members.
 */
export async function checkOcflCase(dir: string, lists?: TrustedLists, expectedFingerprint?: string): Promise<CaseCheck> {
  const empty = { events: 0, members: 0, missing: [], unlisted: [], changed: [], invalid: [], stamps: { valid: 0, invalid: 0 } };
  let state: OcflCaseState;
  try {
    state = await readOcflCase(dir);
  } catch (error) {
    if (error instanceof CaseError && error.reason === 'incomplete') return { ...empty, ok: false, incomplete: true, problem: `not written completely (marker .incomplete): ${error.message}` };
    return { ...empty, ok: false, problem: error instanceof CaseError ? `${error.reason}: ${error.message}` : (error as Error).message };
  }
  // A case whose storage folder is gone (deleted, or left by a run cut
  // short) is a finding of the check, not an error reading the folder.
  if (!((await lstat(state.store.root).catch(() => undefined))?.isDirectory() ?? false)) return { ...empty, ok: false, storageMissing: state.store.root };
  const storage = await checkStorageRoot(state.store.root);
  const anchors = lists === undefined ? undefined : (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain);
  let valid = 0;
  let bad = 0;
  let extraInvalid = 0;
  // Further and later stamps of chain lines that do not fit their line.
  let chainInvalid = 0;
  let last: Date | undefined;
  const signed: Array<SignedLine & { readonly where: string; readonly publicKey?: string }> = [];
  const deviceProblems: string[] = [];
  const logStampAt = new Map<number, Date>();
  for (const [i, line] of state.lines.entries()) {
    const seq = i + 1;
    const digest = createHash('sha256').update(line, 'utf8').digest();
    const tsr = await state.readLog(`stamps/${seq}.tsr`).catch(() => undefined);
    let provenAt: Date | undefined;
    if (tsr !== undefined) {
      try {
        const { token } = await verifyTimeStamp(tsr, digest, undefined, anchors);
        provenAt = token.genTime;
        if (last !== undefined && token.genTime.getTime() < last.getTime() - 1000) bad += 1;
        else {
          valid += 1;
          last = token.genTime;
        }
      } catch {
        bad += 1;
      }
    }
    // Further authorities' stamps and a stamp added later must fit the
    // line too; one that does not is counted and reported.
    for (const name of [...Array.from({ length: MAX_EVENT_STAMPS - 1 }, (_, n) => `${seq}.${n + 2}.tsr`), `${seq}.late.tsr`]) {
      const more = await state.readLog(`stamps/${name}`).catch(() => undefined);
      if (more === undefined) continue;
      await verifyTimeStamp(more, digest, undefined, anchors).catch(() => {
        extraInvalid += 1;
      });
    }
    if (provenAt !== undefined) logStampAt.set(seq, provenAt);
    const lineDevice = await lineDeviceProblem((name) => state.readLog(`device-signatures/${name}`).catch(() => undefined), seq, line);
    if (lineDevice.problem !== undefined) deviceProblems.push(`case log ${lineDevice.problem}`);
    else if (lineDevice.record !== undefined) signed.push({ seq, deviceId: lineDevice.record.deviceId, fingerprint: deviceFingerprint(lineDevice.record), publicKey: lineDevice.record.publicKey, ...(provenAt === undefined ? {} : { provenAt }), where: 'case log' });
  }
  // Members against their objects; objects the log never took in.
  const takenIn = new Set(state.events.filter((e) => e.action === 'added' && e.captureId !== undefined).map((e) => e.captureId as string));
  const unlisted = storage.objects.filter((id) => id !== objectId(state.store.info.logObject)).filter((id) => !takenIn.has(id.replace(/^urn:uuid:/u, '')));
  const missing: string[] = [];
  const changed: string[] = [];
  const invalid: string[] = [];
  const custodyMismatch = new Set<string>();
  const chains: { captureId: string; events: readonly CustodyEvent[] }[] = [];
  const { strange, orphans } = await storageOddities(state);
  for (const m of state.members) {
    if ((await state.store.captureInventory(m.captureId).catch(() => undefined)) === undefined) {
      missing.push(m.folder);
      continue;
    }
    let source: Awaited<ReturnType<CaseStore['captureSource']>>;
    try {
      source = await state.store.captureSource(m);
    } catch {
      changed.push(m.folder);
      continue;
    }
    let folderCheck: Awaited<ReturnType<typeof checkFolder>>;
    try {
      folderCheck = await checkFolder({ label: m.folder, source }, undefined, lists);
    } catch {
      invalid.push(m.folder);
      continue;
    }
    if (!folderCheck.ok) invalid.push(m.folder);
    chainInvalid += (folderCheck.custody?.extraInvalid ?? 0) + (folderCheck.custody?.lateInvalid ?? 0);
    for (const l of folderCheck.custody?.signedLines ?? []) signed.push({ ...l, where: m.folder });
    const lines = await state.store.chain(m.captureId).catch(() => undefined);
    const checked = lines === undefined || lines.length === 0 ? undefined : await checkCustody(`${lines.join('\n')}\n`, { captureId: m.captureId });
    if (checked?.ok === true) chains.push({ captureId: m.captureId, events: checked.events });
    for (const e of state.events) {
      if (e.custodyHead === undefined || e.captureId !== m.captureId) continue;
      const named = checked?.events.find((x) => x.seq === e.custodyHead?.seq);
      if (checked?.ok !== true || named?.sha256 !== e.custodyHead.sha256) custodyMismatch.add(m.folder);
    }
  }
  const pairs = await checkCaseLog(state.lines.join('\n'), state.store.info.caseId);
  const hints = roleHints(state.events, chains);
  const devices = deviceReport(state.events, signed, deviceProblems, logStampAt);
  const signatures = await checkPlainSignatures(statementSource(state), state.store.info.caseId, state.lines, state.caseJson, registerSeqs(state.events), { stored: true });
  const fingerprintProblem = expectedFingerprint !== undefined && signatures.fingerprint !== normaliseFingerprint(expectedFingerprint);
  const lastEvent = state.events[state.events.length - 1];
  const storageProblems = [...storage.problems, ...strange.map((x) => `not a file this tool writes: ${x}`), ...orphans.map((x) => `belongs to no line: ${x}`)];
  const ok =
    storageProblems.length === 0 && missing.length === 0 && unlisted.length === 0 && changed.length === 0 && invalid.length === 0 && bad === 0 && custodyMismatch.size === 0 &&
    devices.problems.length === 0 && signatures.problems.length === 0 && !fingerprintProblem;
  return {
    ok,
    caseId: state.store.info.caseId,
    events: state.events.length,
    members: state.members.length,
    ...(lastEvent === undefined ? {} : { root: lastEvent.root }),
    missing,
    unlisted,
    changed,
    invalid,
    stamps: { valid, invalid: bad, ...(last === undefined ? {} : { last }), ...(extraInvalid === 0 ? {} : { extraInvalid }), ...(chainInvalid === 0 ? {} : { chainInvalid }) },
    storage: { objects: storage.objects.length, problems: storageProblems, ...(strange.length === 0 ? {} : { strange }), ...(orphans.length === 0 ? {} : { orphans }) },
    ...(custodyMismatch.size === 0 ? {} : { custodyMismatch: [...custodyMismatch] }),
    ...((pairs.openHandovers ?? []).length === 0 ? {} : { openHandovers: pairs.openHandovers }),
    ...(hints.length === 0 ? {} : { roleHints: hints }),
    ...(devices.signedLines === 0 && devices.registered === 0 && devices.problems.length === 0 ? {} : { devices }),
    ...(signatures.fingerprint === undefined && signatures.problems.length === 0 && signatures.unconfirmedRegister === undefined ? {} : { signatures }),
    ...(fingerprintProblem ? { fingerprintMismatch: { expected: normaliseFingerprint(expectedFingerprint ?? ''), found: signatures.fingerprint ?? '' } } : {}),
  };
}

/**
 * What: Builds the inclusion proof of one capture (by identifier or folder
 *   name) at one event of a case stored in OCFL.
 * Why: "case prove".
 * Security/quality: The member list is rebuilt from the log; the stamp of
 *   that event goes along if there is one.
 */
export async function proveOcfl(dir: string, which: string, seq?: number): Promise<CaseProof> {
  const state = await readOcflCase(dir);
  const everyMember = new Map<string, string>();
  for (const e of state.events) if (e.captureId !== undefined && e.folder !== undefined) everyMember.set(e.folder, e.captureId);
  const captureId = everyMember.get(which) ?? which;
  const at = seq ?? state.events.length;
  const tsr = await state.readLog(`stamps/${at}.tsr`).catch(() => undefined);
  return buildCaseProof(state.lines.join('\n'), captureId, at, tsr);
}

/**
 * What: Records in the case log that a member's chain moved on.
 * Why: Called after "custody" on a capture inside a case stored in OCFL,
 *   so the case log anchors the chain too.
 * Security/quality: Only for members; a damaged log throws, so the caller
 *   reports that the case was not updated.
 */
export async function ocflRecordChainHead(dir: string, captureId: string, head: LineRef, now: Date, stamp?: LineStamper): Promise<{ seq: number; stampedAt?: Date; stampFailed?: true } | undefined> {
  const state = await readOcflCase(dir);
  if (!state.members.some((m) => m.captureId === captureId)) return undefined;
  const r = await appendOcflLine(state, { action: 'custody', captureId, custodyHead: head }, now, stamp);
  return { seq: r.event.seq, ...(r.stampedAt === undefined ? {} : { stampedAt: r.stampedAt }), ...(r.stampFailed === undefined ? {} : { stampFailed: true }) };
}

/**
 * What: Writes a case stored in OCFL out in the folder layout (case.json,
 *   case-log.jsonl with its stamps and device signatures, member folders
 *   with chains, stamp folders and private records, selectors.json) into a
 *   new folder.
 * Why: Encrypting reads this layout; it is the tool's internal exchange
 *   form, never kept next to the case.
 * Security/quality: The target must be new or empty and should be private
 *   (the caller makes it in the system's private temporary folder); every
 *   file is read digest-checked; the case's signing key and statements are
 *   not written (an encrypted case has its own).
 */
export async function materialiseCase(dir: string, target: string): Promise<void> {
  const state = await readOcflCase(dir);
  await mkdir(target, { recursive: true, mode: 0o700 });
  if ((await readdir(target)).length > 0) throw new CaseError('exists', target);
  const info = JSON.parse(new TextDecoder().decode(state.caseJson)) as Record<string, unknown>;
  const { layout: _layout, logObject: _log, signing: _signing, ...plain } = info;
  const put = async (rel: string, data: Uint8Array | string): Promise<void> => {
    const full = join(target, ...rel.split('/'));
    await mkdir(dirname(full), { recursive: true, mode: 0o700 });
    await writeFile(full, data, { flag: 'wx', mode: 0o600 });
  };
  await put(CASE_FILE, `${JSON.stringify(plain, null, 2)}\n`);
  await put('case-log.jsonl', state.lines.map((l) => `${l}\n`).join(''));
  for (const name of state.logNames) {
    if (!isLogObjectPath(name)) continue;
    const data = name.startsWith('stamps/') ? await state.readLog(name) : name.startsWith('device-signatures/') ? await state.readLog(name) : undefined;
    if (data === undefined) continue;
    await put(name.startsWith('stamps/') ? `case-log/${name.slice('stamps/'.length)}` : `${CASE_SIGNATURE_FOLDER}/${name.slice('device-signatures/'.length)}`, data);
  }
  for (const m of state.members) {
    const id = m.captureId;
    const names = await state.store.captureNames(id);
    const inventory = await state.store.captureInventory(id);
    if (inventory === undefined) throw new CaseError('broken', `${m.folder}: not stored in the case`);
    for (const name of names) {
      if (!isCaptureObjectPath(name, m.folder)) continue;
      const data = await readHeadFile(state.store.root, objectId(id), inventory, name);
      if (data === undefined) continue;
      if (name.startsWith(`${m.folder}/`) || name === `${m.folder}_private.json`) await put(name, data);
      else if (name.startsWith('custody/') && !/^custody\/[1-9][0-9]*\.json$/u.test(name)) await put(`${custodyStampFolder(m.folder)}/${name.slice('custody/'.length)}`, data);
    }
    const chain = await state.store.chain(id);
    if (chain.length > 0) await put(custodyFileName(m.folder), chain.map((l) => `${l}\n`).join(''));
  }
  const selectors = await readFile(join(dir, SELECTORS_FILE)).catch(() => undefined);
  if (selectors !== undefined) await put(SELECTORS_FILE, new Uint8Array(selectors));
}

/** What belongs to a case stored in OCFL at the top of its folder. */
export const OCFL_ROOT_ENTRIES: ReadonlySet<string> = new Set([CASE_FILE, 'ocfl', SELECTORS_FILE, INCOMPLETE_MARK]);

/**
 * What: Takes a case in the folder layout into a new case stored in OCFL,
 *   keeping its identity, every case log line (byte for byte) with its
 *   stamps, device signatures and statements, and every member with its
 *   chain and side files.
 * Why: "case open" (the opened copy of an encrypted case) and "case
 *   migrate" (cases made before cases were stored in OCFL).
 * Security/quality:
 *   - The source must pass the full case check first; it is only read.
 *   - One version per case log line, so the storage shows the same steps.
 *   - Stamps and signatures in a capture's side folder that fit no chain
 *     line (left by a stopped run) are not taken; they are returned in
 *     "setAside" for the caller to name, and stay in the source.
 *   - A case with a signing key needs its passphrase: case.json changes
 *     (layout), so key holders confirm the new state with a statement;
 *     without it the migration stops before anything is written.
 *   - All of it is written into a hidden working folder inside the target
 *     (so it works on the root of a volume too, where nothing can be
 *     renamed across), marked ".incomplete"; only when complete are its
 *     entries moved up, and the marker on the target is removed last. On
 *     any error or stop signal the run takes back the working folder, what
 *     it placed, its marker and the folders it made – in the target only
 *     what its journal shows it made and is unchanged; anything else at
 *     the names it placed stays and is named ("foreign-left"; on a stop
 *     signal through options.onStopLeft, which must write synchronously;
 *     its last two arguments say that a step of taking back failed, and
 *     what is known about the marker), and then the marker stays, too: the
 *     run cannot rule out that contents of its own, decrypted ones after
 *     "case open", are among them. Entries are placed without replacing
 *     anything (placeEntry). If a step fails, or
 *     the process is killed outright, the marker stays and every command
 *     refuses the case, so a cut-short run never leaves a case that looks
 *     whole. If the marker is missing and cannot be made anew, or cannot be
 *     checked, the user is told so ("unmarked", "marker-unknown").
 *   - options.claimed: a claim the caller made already (claimCaseTarget);
 *     the run then owns it and gives it back on failure.
 *   - options.fs replaces the file system steps in tests only (MoveFs).
 */
export async function importLegacyCase(source: string, target: string, options: { lists?: TrustedLists; signingPassphrase?: string; now?: Date; env?: NodeJS.ProcessEnv; note?: string; fs?: MoveFs; claimed?: CaseTargetClaim; onStopLeft?: (target: string, left: readonly string[], incomplete: boolean, marker: MarkerState) => void } = {}): Promise<{ caseId: string; members: number; events: number; fingerprint?: string; setAside: readonly string[] }> {
  const fs = options.fs ?? NODE_MOVE_FS;
  const finalTarget = resolve(target);
  const setAside: string[] = [];
  let read: { legacy: Awaited<ReturnType<typeof readCase>>; sourceJson: Uint8Array; signing: ReturnType<typeof plainSigningOf>; secretKey?: string } | undefined;
  const taken = (): NonNullable<typeof read> => read as NonNullable<typeof read>;
  const result = await placeCase(
    finalTarget,
    {
      fs,
      ...(options.claimed === undefined ? {} : { claimed: options.claimed }),
      onStopLeft: (l) => options.onStopLeft?.(l.target, l.left, l.stepFailed, l.marker),
    },
    async () => {
      const check = await checkCase(source, options.lists);
      if (!check.ok && !onlyDeviceFindings(check)) throw new CaseError('broken', check.problem ?? 'the case does not pass its check');
      const legacy = await readCase(source);
      const sourceJson = new Uint8Array(await readFile(join(source, CASE_FILE)));
      const signing = plainSigningOf(sourceJson);
      if (signing === undefined) {
        read = { legacy, sourceJson, signing };
        return;
      }
      if (options.signingPassphrase === undefined) throw new PlainSignError('needs-passphrase', 'a signed case needs its signing passphrase to move');
      const secretKey = await openPlainSigningKey(source, legacy.info.caseId, sourceJson, options.signingPassphrase);
      // The move signs the state and pins it anew: never over a log that
      // was rolled back since this device saw it.
      await keyholderPreflight(source, legacy, sourceJson, options.env ?? process.env);
      read = { legacy, sourceJson, signing, secretKey };
    },
    (work) => moveInto(work, setAside, taken().legacy, taken().sourceJson, taken().signing, taken().secretKey),
    async (built, place) => {
      await place();
      return built;
    },
  );
  const { legacy } = taken();
  if (result.fingerprint !== undefined) {
    const lines = (await readOcflCase(finalTarget)).lines;
    await writePin(plainPinId(legacy.info.caseId), await pinLocations(finalTarget), pinAt(result.fingerprint, lines, true), options.env ?? process.env, true);
  }
  return { caseId: legacy.info.caseId, members: legacy.members.length, events: result.events, ...(result.fingerprint === undefined ? {} : { fingerprint: result.fingerprint }), setAside };

  async function moveInto(target: string, setAside: string[], legacy: Awaited<ReturnType<typeof readCase>>, sourceJson: Uint8Array, signing: ReturnType<typeof plainSigningOf>, secretKey: string | undefined): Promise<{ events: number; fingerprint?: string }> {
  const now = options.now ?? new Date();
  const info = { ...(JSON.parse(new TextDecoder().decode(sourceJson)) as Record<string, unknown>), layout: OCFL_LAYOUT, logObject: randomUUID() };
  await fs.writeFile(join(target, CASE_FILE), `${JSON.stringify(info, null, 2)}\n`, { flag: 'wx', mode: 0o644 });
  await fs.writeFile(join(target, CASE_README), CASE_README_TEXT, { flag: 'wx', mode: 0o644 });
  await initStorageRoot(join(target, OCFL_FOLDER));
  if (signing !== undefined) {
    await mkdir(join(target, 'casekey'), { recursive: true });
    await writeFile(join(target, PLAIN_SIGNING_FILE), await readFile(join(source, PLAIN_SIGNING_FILE)), { flag: 'wx', mode: 0o644 });
  }
  const store = await CaseStore.open(target);
  const optional = async (rel: string): Promise<Uint8Array | undefined> => readFile(join(source, ...rel.split('/'))).then((b) => new Uint8Array(b), () => undefined);
  for (const [i, line] of legacy.lines.entries()) {
    const seq = i + 1;
    const files = new Map<string, Uint8Array>([[logLinePath(seq), new TextEncoder().encode(`${line}\n`)]]);
    for (const name of [`${seq}.tsr`, `${seq}.late.tsr`, ...Array.from({ length: MAX_EVENT_STAMPS - 1 }, (_, n) => `${seq}.${n + 2}.tsr`)]) {
      const data = await optional(`case-log/${name}`);
      if (data !== undefined) files.set(`stamps/${name}`, data);
    }
    const device = (JSON.parse(line) as { device?: unknown }).device;
    if (typeof device === 'string' && isDeviceId(device)) {
      const sig = await optional(`${CASE_SIGNATURE_FOLDER}/${seq}.dsig`);
      const record = await optional(`${CASE_SIGNATURE_FOLDER}/device-${device}.json`);
      if (sig !== undefined) files.set(`device-signatures/${seq}.dsig`, sig);
      if (record !== undefined) files.set(`device-signatures/device-${device}.json`, record);
    }
    // Only statements that fit their line move along (see statementFits).
    const statement = signing === undefined ? undefined : await optional(`signatures/${seq}.json`);
    if (statement !== undefined && signing !== undefined && (await statementFits(statement, legacy.info.caseId, seq, line, signing.publicKey))) files.set(`signatures/${seq}.json`, statement);
    await store.commitLog(files, now);
  }
  for (const m of legacy.members) {
    const taken = await captureFiles(join(source, m.folder), true);
    setAside.push(...setAsideChainLeftovers(taken.files, m.folder, taken.chain === undefined ? [] : taken.chain.split('\n').filter((l) => l !== '')));
    if (taken.chain !== undefined) for (const [i, line] of taken.chain.split('\n').filter((l) => l !== '').entries()) taken.files.set(chainLinePath(i + 1), new TextEncoder().encode(`${line}\n`));
    await store.commitCapture(m.captureId, taken.files, now);
  }
  const selectors = await optional(SELECTORS_FILE);
  if (selectors !== undefined) await writeFile(join(target, SELECTORS_FILE), selectors, { flag: 'wx', mode: 0o600 });
  let fingerprint: string | undefined;
  let events = legacy.lines.length;
  // The move is recorded as a note (when asked, e.g. by "case migrate");
  // in a signed case, case.json changed (it now names the storage), so key
  // holders confirm the moved case with a statement over that new line.
  // Nothing copied is replaced.
  if (options.note !== undefined || secretKey !== undefined) {
    const state = await readOcflCase(target, { building: true });
    await appendOcflLine(state, { action: 'note', note: options.note ?? 'Moved into OCFL storage' }, now, undefined, secretKey === undefined ? undefined : { secretKey, purpose: 'state' });
    events += 1;
    if (signing !== undefined) fingerprint = fingerprintOf(legacy.info.caseId, signing);
  }
  return { events, ...(fingerprint === undefined ? {} : { fingerprint }) };
  }
}
