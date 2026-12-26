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
import { linkSync, lstatSync, mkdirSync, readdirSync, renameSync, rmdirSync, rmSync, unlinkSync, writeFileSync, type BigIntStats } from 'node:fs';
import { link, lstat, mkdir, readdir, readFile, rename, rm, rmdir, stat, unlink, writeFile } from 'node:fs/promises';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { onSignal } from './cleanup.ts';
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
import { continuesPin, countingPin, fingerprintOf, normaliseFingerprint, pinAt, readPin, writePin } from './casesign.ts';
import { CASE_README, CaseStore, chainLinePath, deviceFiles, isCaptureObjectPath, isLogObjectPath, logLinePath, OCFL_LAYOUT, objectId, stampFiles } from './casestore.ts';
import { checkFolder, lineDeviceProblem, type SignedLine } from './check.ts';
import { deviceField, type LineStamper } from './custody.ts';
import { activeDevice, CASE_SIGNATURE_FOLDER, deviceFingerprint } from './device.ts';
import { checkStorageRoot, initStorageRoot, OCFL_FOLDER, readHeadFile } from './ocfl.ts';
import { verifyTimeStamp } from './timestamp.ts';
import { checkPlainSignatures, createPlainSigningKey, hasSigningField, hasStatementFor, lineNonce, MIN_SIGNING_PASSPHRASE, openPlainSigningKey, PLAIN_SIGNING_FILE, PlainSignError, plainSigningOf, statementBytes, statementFits } from './plainsign.ts';
import type { TrustedLists } from './trustedlist.ts';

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

/** Marker of a case still being written; every command refuses such a case. */
export const INCOMPLETE_MARK = '.incomplete';
/** What belongs to a case stored in OCFL at the top of its folder. */
export const OCFL_ROOT_ENTRIES: ReadonlySet<string> = new Set([CASE_FILE, 'ocfl', SELECTORS_FILE, INCOMPLETE_MARK]);
/** Name start of the working folder of a move or opening inside the target. */
const MOVE_PREFIX = '.ptp-move-';

/**
 * What: Entries an operating system or a volume makes by itself (Finder
 *   and Spotlight data, the volume's recycle bin, file system repair
 *   folders, Windows thumbnails); only these may already be in the target
 *   of a move or an opening.
 * Why: A new disk image or a folder opened in a file manager holds them
 *   before the user put anything there; refusing them would make such
 *   targets unusable.
 * Security/quality: The list is closed and exact; anything else, hidden
 *   entries such as ".env" or ".git" included, refuses the target, so
 *   nothing of the user's ends up in an evidence folder.
 */
export const SYSTEM_ENTRIES: ReadonlySet<string> = new Set(['.DS_Store', '.fseventsd', '.Spotlight-V100', '.Trashes', '.TemporaryItems', '.DocumentRevisions-V100', '.apdisk', '.VolumeIcon.icns', '.com.apple.timemachine.donotpresent', 'lost+found', 'System Volume Information', '$RECYCLE.BIN', 'desktop.ini', 'Thumbs.db']);
/**
 * What: Name of the working folder of a move or an opening: the prefix and
 *   a random UUID.
 * Why: Only a folder with exactly this name (and its inner marker, see
 *   isLeftWorkFolder) is ever cleared as left behind.
 * Security/quality: A user's folder such as ".ptp-move-notes" never
 *   matches, so it is never deleted.
 */
const WORK_FOLDER = /^\.ptp-move-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;

/**
 * What: Checks the target of a move or an opening without changing it: a
 *   new folder, or an existing one (also through a link) that holds only
 *   entries the system makes by itself (SYSTEM_ENTRIES, AppleDouble "._"
 *   files) or working folders this tool left behind.
 * Why: One rule, checked before anything is written, so a run is not
 *   refused halfway; the root of a volume (a disk image for an opened copy)
 *   and a linked evidence folder are valid targets.
 * Security/quality: A marker of another run (or of one ended hard)
 *   refuses the target as incomplete; a file, a broken link, a target
 *   named like a working folder, or any other entry (hidden ones such as
 *   ".env" or ".git" included) refuse the target with "exists".
 */
export async function checkCaseTarget(target: string): Promise<void> {
  if (basename(target).startsWith(MOVE_PREFIX)) throw new CaseError('exists', target);
  const link = await lstat(target).catch(() => undefined);
  if (link === undefined) return;
  const info = await stat(target).catch(() => undefined);
  if (info?.isDirectory() !== true) throw new CaseError('exists', target);
  for (const n of await readdir(target)) {
    // A marker means another run is writing here, or one was ended hard;
    // the user is told which folder it is.
    if (n === INCOMPLETE_MARK) throw new CaseError('incomplete', target);
    if (SYSTEM_ENTRIES.has(n) || n.startsWith('._')) continue;
    if (WORK_FOLDER.test(n) && (await isLeftWorkFolder(join(target, n)))) continue;
    throw new CaseError('exists', target);
  }
}

/**
 * What: Tells whether an entry is a working folder this tool left: a real
 *   folder (not a link) with the UUID name and its ".incomplete" marker.
 * Why: Only such folders may be cleared; anything else could be the user's.
 * Security/quality: lstat, so a link is never followed or taken for one.
 */
async function isLeftWorkFolder(path: string): Promise<boolean> {
  const info = await lstat(path).catch(() => undefined);
  if (info?.isDirectory() !== true) return false;
  return (await lstat(join(path, INCOMPLETE_MARK)).catch(() => undefined))?.isFile() === true;
}

/**
 * What: The file system steps a move or an opening takes in its target:
 *   making folders, writing the markers and the first files, moving entries
 *   up, and removing the working folder, the marker and folders it made
 *   (also when a failed run takes its work back).
 * Why: Tests replace single steps with failing ones to show that a run
 *   which fails at any of these steps takes back what it did.
 * Security/quality: Only code can pass another set (importLegacyCase's and
 *   claimCaseTarget's arguments); no command-line option or environment
 *   variable reaches it, so no one can make a run fail on purpose from
 *   outside.
 */
export interface MoveFs {
  /** Makes one folder; fails (EEXIST) if the name is taken. */
  mkdir(path: string, options: { mode?: number }): Promise<void>;
  writeFile(path: string, data: string | Uint8Array, options: { flag: string; mode: number }): Promise<void>;
  rename(from: string, to: string): Promise<void>;
  /** A second name for a file; fails (EEXIST) if the new name is taken. */
  link(from: string, to: string): Promise<void>;
  rm(path: string, options: { recursive?: boolean; force?: boolean }): Promise<void>;
  rmdir(path: string): Promise<void>;
  unlink(path: string): Promise<void>;
  /** Exact numbers (bigint): on Windows file numbers go beyond what a plain number holds. */
  lstat(path: string): Promise<BigIntStats>;
  readdir(path: string): Promise<string[]>;
  /** The same steps, synchronous, for taking back on a stop signal. */
  rmSync(path: string, options: { recursive?: boolean; force?: boolean }): void;
  rmdirSync(path: string): void;
  unlinkSync(path: string): void;
  lstatSync(path: string): BigIntStats;
  /** Makes a file; fails (EEXIST) if the name is taken, also by a link. */
  writeFileSync(path: string, data: string, options: { flag: 'wx'; mode: number }): void;
  readdirSync(path: string): string[];
}

/**
 * What: The real file system steps (see MoveFs).
 * Why: The default for every run; only tests pass another set.
 * Security/quality: Every step that changes the target runs synchronously
 *   (each is one quick call), so none is ever half done in the background
 *   when a stop signal is handled: the signal step sees what happened, and
 *   nothing appears after it has taken back. Reading stays asynchronous.
 */
export const NODE_MOVE_FS: MoveFs = {
  mkdir: async (p, o) => void mkdirSync(p, o),
  writeFile: async (p, d, o) => writeFileSync(p, d, o),
  rename: async (a, b) => renameSync(a, b),
  link: async (a, b) => linkSync(a, b),
  rm: async (p, o) => rmSync(p, o),
  rmdir: async (p) => rmdirSync(p),
  unlink: async (p) => unlinkSync(p),
  lstat: async (p) => lstat(p, { bigint: true }),
  readdir: async (p) => readdir(p),
  rmSync,
  rmdirSync,
  unlinkSync,
  lstatSync: (p) => lstatSync(p, { bigint: true }),
  readdirSync: (p) => readdirSync(p),
  writeFileSync: (p, d, o) => writeFileSync(p, d, o),
};

/**
 * What this run made, by path relative to the target: file system identity
 * and, for files, size, change time (mtime) and status change time (ctime).
 */
type MoveJournal = Map<string, JournalEntry>;

/** One entry of the journal (see MoveJournal). */
interface JournalEntry {
  readonly dev: bigint;
  readonly ino: bigint;
  readonly dir: boolean;
  readonly size: bigint;
  readonly mtimeNs: bigint;
  readonly ctimeNs: bigint;
}

/**
 * What: The journal entry of an entry as it is now (see MoveJournal).
 * Why: The journal is written once from the finished working folder and
 *   renewed for an entry right after it is placed (placing sets its status
 *   change time).
 * Security/quality: Exact lstat values only (bigint, so two file numbers
 *   never look alike through rounding); links are recorded, not followed.
 */
function journalEntry(info: BigIntStats): JournalEntry {
  return { dev: info.dev, ino: info.ino, dir: info.isDirectory(), size: info.size, mtimeNs: info.mtimeNs, ctimeNs: info.ctimeNs };
}

/**
 * What: Tells whether an entry still looks as recorded, whatever its file
 *   number: same device and kind and, for a file, same size and change time.
 * Why: Some file systems give an entry a new number when it is moved
 *   (FAT on Windows), so the number alone cannot always be asked for.
 * Security/quality: Never enough by itself to call an entry the run's own;
 *   used together with the file number or right after a rename that worked.
 */
function looksAsRecorded(made: JournalEntry, info: BigIntStats): boolean {
  return made.dev === info.dev && made.dir === info.isDirectory() && (made.dir || (made.size === info.size && made.mtimeNs === info.mtimeNs));
}

/**
 * What: Records every folder and file of the finished working folder (its
 *   marker excepted) before anything moves into the target.
 * Why: Taking back may only remove what this run made. A move usually
 *   keeps device and inode, so each entry can later be recognised in the
 *   target; where it does not, renewPlaced records the new number.
 * Security/quality: Links are recorded as what they are (lstat) and never
 *   followed.
 */
async function journalOf(work: string): Promise<MoveJournal> {
  const journal: MoveJournal = new Map();
  const walk = async (dir: string, rel: string): Promise<void> => {
    for (const name of await readdir(dir)) {
      if (rel === '' && name === INCOMPLETE_MARK) continue;
      const path = join(dir, name);
      const key = rel === '' ? name : `${rel}/${name}`;
      const info = await lstat(path, { bigint: true });
      journal.set(key, journalEntry(info));
      if (info.isDirectory()) await walk(path, key);
    }
  };
  await walk(work, '');
  return journal;
}

/**
 * What: Tells whether an entry in the target is, unchanged, one this run
 *   made (see journalOf).
 * Why: The single rule of taking back: only what the run provably made.
 * Security/quality: Same device and inode and kind; a file must also keep
 *   its size, its change time and its status change time, so one written
 *   to since is left alone, even if its change time was set back (that
 *   sets the status change time anew). "moving" names the one entry whose
 *   placing was under way: placing itself sets its status change time, so
 *   for it only identity, size and change time count.
 */
function madeByRun(journal: MoveJournal, rel: string, info: BigIntStats, moving?: string): boolean {
  const made = journal.get(rel);
  if (made === undefined || made.ino !== info.ino || !looksAsRecorded(made, info)) return false;
  return made.dir || rel === moving || made.ctimeNs === info.ctimeNs;
}

/**
 * What: Records an entry anew right after it was placed without an error:
 *   its new status change time and, if it was renamed and the file system
 *   gave it a new number, that number (for a folder also those of the
 *   run's entries in it).
 * Why: Placing sets the status change time, and FAT on Windows numbers a
 *   file by its place in the folder. Without this the run would not know
 *   its own entries again when it takes them back, and part of a decrypted
 *   case would stay without its marker.
 * Security/quality: Runs synchronously, straight after a step that reported
 *   success, so no stop signal can come between; after a step that went
 *   through but reported an error, a signal can. A new number is taken only
 *   after a rename counted as done (see placeEntry), once the old name is
 *   provably gone, and only for an entry that looks as recorded; entries
 *   that are not in the journal are never added. An entry that changed or
 *   cannot be read is not recorded anew: taking back then leaves it, names
 *   it and keeps the marker.
 */
function renewPlaced(fs: MoveFs, journal: MoveJournal, from: string, to: string, name: string, renamed: boolean): void {
  const info = lstatOrNone(fs, to);
  const made = journal.get(name);
  if (info === undefined || made === undefined) return;
  if (madeByRun(journal, name, info, name)) {
    journal.set(name, journalEntry(info));
    return;
  }
  if (!renamed || !goneSync(fs, from)) return;
  const renew = (rel: string, path: string): void => {
    const was = journal.get(rel);
    const now = lstatOrNone(fs, path);
    if (was === undefined || now === undefined || !looksAsRecorded(was, now)) return;
    if (was.ino !== now.ino) journal.set(rel, journalEntry(now));
    if (was.dir) for (const n of fs.readdirSync(path)) renew(`${rel}/${n}`, join(path, n));
  };
  renew(name, to);
}

/**
 * What: lstat, or nothing if the entry is not there or cannot be read
 *   (synchronous).
 * Why: Only an entry that is seen can be recorded anew.
 * Security/quality: "Nothing" does not mean that the name is free or the
 *   entry gone; that is what goneSync and isGone are for.
 */
function lstatOrNone(fs: MoveFs, path: string): BigIntStats | undefined {
  try {
    return fs.lstatSync(path);
  } catch {
    return undefined;
  }
}

/**
 * What: Tells whether an error of lstat says that there is no such entry.
 * Why: Any other error (a drive that does not answer, no permission) leaves
 *   open what is there.
 * Security/quality: In doubt an entry counts as still there, so nothing of
 *   a case is forgotten and no name is taken for free.
 */
function isGone(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === 'ENOENT';
}

/** Whether a name is provably free (synchronous; see isGone). */
function goneSync(fs: MoveFs, path: string): boolean {
  try {
    fs.lstatSync(path);
    return false;
  } catch (error) {
    return isGone(error);
  }
}

/**
 * What: The codes with which a file system says it has no hard links.
 * Why: FAT and exFAT give EPERM or ENOTSUP on macOS and Linux, and on
 *   Windows EISDIR; there a file is moved onto a free name instead.
 * Security/quality: Only asked for a file. It is moved instead only if its
 *   new name is provably free; if something is there, these codes count as
 *   "taken" only for an entry that cannot be the run's (see placeEntry).
 *   Any other code (no space, no permission) fails the move.
 */
const NO_HARD_LINKS = new Set(['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EISDIR']);

/**
 * What: The codes with which a rename says that something else is at the
 *   new name.
 * Why: Any other error (a drive that does not answer, no space) can come in
 *   the middle of a step, with part of the entry at the new name already.
 * Security/quality: Windows answers EPERM for a taken name, but also for
 *   much else, so EPERM is not among them: in doubt the marker stays.
 */
const NAME_TAKEN = new Set(['EEXIST', 'ENOTEMPTY', 'ENOTDIR', 'EISDIR']);

/**
 * What: Places one finished entry of the working folder in the target
 *   under the same name, without ever replacing anything there: a file
 *   gets its new name as a hard link (which fails if the name is taken)
 *   and loses the old one; a folder is moved only onto a name that is free.
 * Why: A plain rename replaces a file of the same name that someone put
 *   into the target meanwhile; that file would be lost, or, if the run then
 *   failed, taken back as if it were the run's.
 * Security/quality: A name that is taken is reported as "exists" and the
 *   entry there is left as it is; but only if it is provably not the run's
 *   own: it was there before the first step, or the step says so and the
 *   entry cannot be the run's (see mayBeOwn). In doubt the step's error is
 *   passed on, and taking back looks at the entry (and keeps the marker if
 *   it cannot tell). Where the file system has no hard links (FAT, exFAT) a
 *   file is moved like a folder: onto a name that was free just before.
 *   Only an entry made in that same instant could be replaced then (for a
 *   folder only an empty one, as a rename never replaces a folder with
 *   content). Returns whether the entry was renamed (it may then have a new
 *   file number, see renewPlaced).
 */
async function placeEntry(fs: MoveFs, from: string, to: string): Promise<boolean> {
  const source = await fs.lstat(from);
  const recorded = journalEntry(source);
  const inside = new Set(recorded.dir ? await fs.readdir(from) : []);
  // A step may go through and still report an error (a network drive whose
  // reply was lost): the entry at the new name is then this very one, by
  // device, file number, size and change time, and the step counts as
  // done; after a rename the old name must be gone, too.
  const landed = async (step: 'link' | 'rename'): Promise<boolean> => {
    const now = await fs.lstat(to).catch(() => undefined);
    if (now === undefined || now.ino !== recorded.ino || !looksAsRecorded(recorded, now)) return false;
    return step === 'link' || (await fs.lstat(from).then(() => false, isGone));
  };
  const same = (info: BigIntStats | undefined): boolean => info !== undefined && info.ino === recorded.ino && info.dev === recorded.dev;
  const taken = (code: string): CaseError => new CaseError('exists', `${to} (${code})`);
  // Whether the entry at the new name may come from the step that failed.
  // The file number does not tell: a drive may give a second name a number
  // of its own, or rename by copying and then deleting, and stop half way.
  const mayBeOwn = async (step: 'link' | 'rename', there: BigIntStats): Promise<boolean> => {
    if (there.isDirectory() !== recorded.dir) return false;
    // A link is the whole file or nothing; a copy may be cut short.
    if (!recorded.dir) return step === 'rename' || same(there) || (there.size === recorded.size && there.mtimeNs === recorded.mtimeNs);
    const names = await fs.readdir(to).catch(() => undefined);
    return names === undefined || names.length === 0 || names.some((n) => inside.has(n));
  };
  // Ends a failed step: "exists" only if the step says that the name is
  // taken, the run's entry is still at the old name and the one at the new
  // name cannot be the run's; otherwise the step's own error.
  const failed = async (step: 'link' | 'rename', error: unknown): Promise<never> => {
    const code = (error as NodeJS.ErrnoException).code ?? '';
    const here = await fs.lstat(from).catch(() => undefined);
    const there = await fs.lstat(to).catch(() => undefined);
    // A code that says "no hard links" should mean that nothing was made.
    // That is not relied on: mayBeOwn still looks at the entry.
    const says = step === 'link' ? code === 'EEXIST' || NO_HARD_LINKS.has(code) : NAME_TAKEN.has(code);
    if (!says || there === undefined || !same(here) || (await mayBeOwn(step, there))) throw error;
    throw taken(code);
  };
  // Free only if there is provably nothing; a name that cannot be read
  // fails the move.
  const free = async (): Promise<boolean> =>
    fs.lstat(to).then(() => false, (error: unknown) => {
      if (isGone(error)) return true;
      throw error;
    });
  const rename = async (): Promise<true> => {
    await fs.rename(from, to).catch(async (error: unknown) => {
      if (!(await landed('rename'))) await failed('rename', error);
    });
    return true;
  };
  // Nothing was done yet, so what is there now is someone else's.
  if (!(await free())) throw taken('EEXIST');
  if (recorded.dir) return rename();
  let linked = true;
  await fs.link(from, to).catch(async (error: unknown) => {
    if (await landed('link')) return;
    // No hard links on this file system (FAT, exFAT): moved onto a free
    // name instead. Any other error (no space, no permission) is the move's.
    if (!NO_HARD_LINKS.has((error as NodeJS.ErrnoException).code ?? '') || !(await free())) await failed('link', error);
    linked = false;
  });
  if (!linked) return rename();
  await fs.unlink(from);
  return false;
}

/**
 * What: Removes an entry this run placed in the target, and within a
 *   folder only what the run made; everything else stays and is listed.
 * Why: Files someone else put there during the run (or changed since)
 *   must never be deleted; in doubt they stay and are named.
 * Security/quality: Folders are removed only when empty (rmdir), never as
 *   a whole; a step that fails throws, so the caller keeps the marker. An
 *   entry that cannot be read may still be there, so it is listed, too.
 */
async function removeMade(fs: MoveFs, journal: MoveJournal, target: string, rel: string, foreign: string[], moving?: string): Promise<void> {
  const path = join(target, ...rel.split('/'));
  let info: BigIntStats | undefined;
  try {
    info = await fs.lstat(path);
  } catch (error) {
    if (isGone(error)) return;
  }
  if (info === undefined || !madeByRun(journal, rel, info, moving)) {
    foreign.push(rel);
    return;
  }
  if (!info.isDirectory()) return fs.unlink(path);
  for (const name of await fs.readdir(path)) await removeMade(fs, journal, target, `${rel}/${name}`, foreign, moving);
  if (foreign.some((f) => f.startsWith(`${rel}/`))) return;
  await fs.rmdir(path);
}

/**
 * What: removeMade, synchronously, while the process ends on a stop
 *   signal: removes what this run placed and made, unchanged; lists the
 *   rest in "foreign".
 * Why: A signal handler cannot wait for promises; the same rule holds on a
 *   stop as on a failure: only what the run provably made goes.
 * Security/quality: "moving" is the entry whose placing was under way when
 *   the signal came: it is in the target only if its move went through, and
 *   then it is recognised by its identity (see madeByRun). Folders are
 *   removed only when empty; a step that fails throws, so the caller keeps
 *   the marker.
 */
function removeMadeSync(fs: MoveFs, journal: MoveJournal, target: string, rel: string, foreign: string[], moving?: string): void {
  const path = join(target, ...rel.split('/'));
  let info: BigIntStats | undefined;
  try {
    info = fs.lstatSync(path);
  } catch (error) {
    if (isGone(error)) return;
  }
  if (info === undefined || !madeByRun(journal, rel, info, moving)) {
    foreign.push(rel);
    return;
  }
  if (!info.isDirectory()) return fs.unlinkSync(path);
  for (const name of fs.readdirSync(path)) removeMadeSync(fs, journal, target, `${rel}/${name}`, foreign, moving);
  if (foreign.some((f) => f.startsWith(`${rel}/`))) return;
  fs.rmdirSync(path);
}

/**
 * What: What is known about a target's marker: it is there, it is missing,
 *   or it could not be checked.
 * Why: A folder that cannot be read says nothing about its marker, and the
 *   user must not be told that it is missing, nor that it stays.
 * Security/quality: "there" and "missing" are only said when shown; every
 *   caller must deal with the third case, as the type names it.
 */
export type MarkerState = 'there' | 'missing' | 'unknown';

/**
 * What: Makes sure the target carries its ".incomplete" marker: makes it
 *   anew if it is missing; returns what is known about it afterwards.
 * Why: Someone else may have removed the marker during the run. While
 *   anything of a case may be in the target, it must not look like a whole
 *   case, and no message may say that the marker stays if it does not, or
 *   that it is missing if it is only out of reach.
 * Security/quality: Made with "wx", so nothing is replaced and no link is
 *   followed; a link in its place counts as missing, as it may lead
 *   nowhere. If it cannot be looked at, EEXIST still shows that something
 *   has its name; any other error leaves it open ("unknown").
 *   Synchronous, so it also works while a stop signal ends the process.
 */
export function keepMarker(target: string, fs: MoveFs = NODE_MOVE_FS): MarkerState {
  const mark = join(target, INCOMPLETE_MARK);
  try {
    fs.writeFileSync(mark, '', { flag: 'wx', mode: 0o644 });
    return 'there';
  } catch (refused) {
    try {
      return fs.lstatSync(mark).isSymbolicLink() ? 'missing' : 'there';
    } catch (unseen) {
      if (isGone(unseen)) return 'missing';
      return (refused as NodeJS.ErrnoException).code === 'EEXIST' ? 'there' : 'unknown';
    }
  }
}

/**
 * What: The reason to report when something may be left in the target: the
 *   given one while the marker is there, otherwise what is wrong with it.
 * Why: The given reasons say that the marker stays.
 * Security/quality: Nothing is said about the marker that was not shown.
 */
function reasonWith(marker: MarkerState, reason: 'foreign-left' | 'incomplete'): CaseError['reason'] {
  return marker === 'there' ? reason : marker === 'missing' ? 'unmarked' : 'marker-unknown';
}

/**
 * What: Removes the marker of a target.
 * Why: The removal may go through and still report an error (a network
 *   drive whose reply was lost). Taken for a failure, that would undo a
 *   move that is whole, without a marker to cover the undoing.
 * Security/quality: An error is passed over only if the marker is provably
 *   gone; otherwise it is thrown, and the target stays refused.
 */
async function dropMarker(target: string, fs: MoveFs): Promise<void> {
  const mark = join(target, INCOMPLETE_MARK);
  await fs.rm(mark, { force: true }).catch((error: unknown) => {
    if (!goneSync(fs, mark)) throw error;
  });
}

/** dropMarker, synchronously, while the process ends on a stop signal; the same rule holds. */
function dropMarkerSync(target: string, fs: MoveFs): void {
  const mark = join(target, INCOMPLETE_MARK);
  try {
    fs.rmSync(mark, { force: true });
  } catch (error) {
    if (!goneSync(fs, mark)) throw error;
  }
}

/** A target claimed for one run: its path and the first folder the claim made, if any. */
export interface CaseTargetClaim {
  readonly target: string;
  readonly made?: string;
}

/**
 * What: Turns a file system error of a move or an opening into the case
 *   error "move-failed", naming the file and the system's code.
 * Why: "No space left" or "permission denied" in the target must not be
 *   shown as a problem reading the source.
 * Security/quality: Errors that are already the tool's own (CaseError and
 *   the like, without a system code) pass unchanged.
 */
function moveFailed(error: unknown, where: string): unknown {
  const e = error as NodeJS.ErrnoException & { dest?: string };
  if (error instanceof CaseError || typeof e?.code !== 'string') return error;
  // A failed link or rename names the new place in the target (dest), the
  // one the user can act on, rather than the working folder.
  return new CaseError('move-failed', `${e.dest ?? e.path ?? where} (${e.code})`);
}

/**
 * What: Claims the target of a move or an opening for this run: checks it
 *   (checkCaseTarget), makes it and any missing parent folders, and creates
 *   its ".incomplete" marker only if no other run did; then clears working
 *   folders earlier runs left.
 * Why: Two runs into the same target must never mix; the marker, made with
 *   "wx", is the lock, and it also marks the case as incomplete until the
 *   run is done. "case open" claims before it records the opening, so a
 *   target that cannot take the copy leaves no record of an opening.
 * Security/quality: Only "already there" counts as another run's claim;
 *   any other failure (no permission, disk full) is reported as such, and
 *   folders made here are taken back. Returns the first folder made, so a
 *   failed run removes what it made and nothing else.
 */
export async function claimCaseTarget(target: string, fs: MoveFs = NODE_MOVE_FS, onClaim?: (claim: CaseTargetClaim) => void): Promise<CaseTargetClaim> {
  await checkCaseTarget(target);
  const made = await makeMissingFolders(target, fs);
  const claim: CaseTargetClaim = { target, ...(made === undefined ? {} : { made }) };
  try {
    await fs.writeFile(join(target, INCOMPLETE_MARK), '', { flag: 'wx', mode: 0o644 });
    // Handed over at once (before any further wait), so a stop signal from
    // here on takes the claim back.
    onClaim?.(claim);
  } catch (error) {
    // Another run made the marker first: that run owns the target.
    if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw new CaseError('incomplete', target);
    await removeMadeFolders(claim, fs);
    throw moveFailed(error, target);
  }
  for (const n of await readdir(target)) if (WORK_FOLDER.test(n) && (await isLeftWorkFolder(join(target, n)))) await fs.rm(join(target, n), { recursive: true, force: true });
  return claim;
}

/**
 * What: Makes a path's missing folders one by one, from the top down, and
 *   returns the topmost one from which on every folder down to the path was
 *   made here (nothing if the path itself was there already).
 * Why: Taking back removes exactly the folders a claim made. One call that
 *   makes them all reports the first one in the system's own spelling (on
 *   Windows not the target's), which cannot be compared safely; a folder
 *   made by a call of its own is known to be the run's, whatever its name
 *   looks like.
 * Security/quality: A folder that is there already when its turn comes
 *   belongs to someone else, even if it was missing a moment before: it and
 *   everything above it is never taken back. If one cannot be made, those
 *   made before it are removed again, each only while empty.
 */
async function makeMissingFolders(target: string, fs: MoveFs): Promise<string | undefined> {
  const missing: string[] = [];
  for (let dir = target; (await lstat(dir).catch(() => undefined)) === undefined; dir = dirname(dir)) {
    missing.unshift(dir);
    if (dirname(dir) === dir) break;
  }
  let made: string | undefined;
  let last = target;
  for (const dir of missing) {
    try {
      await fs.mkdir(dir, {});
      made ??= dir;
      last = dir;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'EEXIST') {
        made = undefined;
        continue;
      }
      if (made !== undefined) await removeMadeFolders({ target: last, made }, fs);
      throw moveFailed(error, target);
    }
  }
  return made;
}

/**
 * What: Gives a claimed target back unused: removes the marker and the
 *   folders the claim made.
 * Why: "case open" claims before it decrypts; if the opening is then
 *   refused (wrong key, the case changed), the target is as before.
 * Security/quality: Throws if the marker cannot be removed, so the caller
 *   reports it; the target is then still refused by every command.
 */
export async function releaseCaseTarget(claim: CaseTargetClaim, fs: MoveFs = NODE_MOVE_FS): Promise<void> {
  await dropMarker(claim.target, fs);
  await removeMadeFolders(claim, fs);
}

/**
 * What: Removes the folders a claim made, from the target up to the first
 *   folder made, each only while empty.
 * Why: A failed run into "a/b/case" that made all three leaves none of
 *   them behind.
 * Security/quality: rmdir only removes empty folders, so a file the user
 *   or the system put there meanwhile keeps its folder; it stops at the
 *   first folder it cannot remove.
 */
async function removeMadeFolders(claim: CaseTargetClaim, fs: MoveFs): Promise<void> {
  for (const dir of madeFolders(claim)) {
    if (!(await fs.rmdir(dir).then(() => true, () => false))) return;
  }
}

/**
 * What: removeMadeFolders, synchronously, while the process ends on a
 *   signal.
 * Why: A signal handler cannot wait for promises.
 * Security/quality: Same rules: only empty folders, stop at the first
 *   that cannot be removed.
 */
function removeMadeFoldersSync(claim: CaseTargetClaim, fs: MoveFs = NODE_MOVE_FS): void {
  for (const dir of madeFolders(claim)) {
    try {
      fs.rmdirSync(dir);
    } catch {
      return;
    }
  }
}

/**
 * What: The folders a claim made, innermost first, from the target up to
 *   the first folder made.
 * Why: Both removals walk the same list.
 * Security/quality: Never goes above the first folder the claim made, so
 *   a folder that was there before is never touched.
 */
function madeFolders(claim: CaseTargetClaim): string[] {
  // Only a folder on the target's own path (the target or one above it).
  if (claim.made === undefined || !(claim.target === claim.made || claim.target.startsWith(`${claim.made}${sep}`))) return [];
  const out: string[] = [];
  for (let dir = claim.target; ; dir = dirname(dir)) {
    out.push(dir);
    if (dir === claim.made || dirname(dir) === dir) break;
  }
  return out;
}

/**
 * What: Gives a claimed target back on a stop signal (see
 *   releaseCaseTarget), synchronously.
 * Why: "case open" holds a claim while it decrypts; Ctrl+C then must not
 *   leave the marker behind.
 * Security/quality: Throws if the marker cannot be removed, so the signal
 *   step can say so; the target is then still refused by every command.
 */
export function releaseCaseTargetSync(claim: CaseTargetClaim, fs: MoveFs = NODE_MOVE_FS): void {
  dropMarkerSync(claim.target, fs);
  removeMadeFoldersSync(claim, fs);
}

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
  let claim = options.claimed;
  let work: string | undefined;
  // Entries this run moved into the target, and the journal of what it
  // made: taking back removes only these, unchanged, so nothing someone
  // else put there or changed meanwhile is ever removed.
  const placed: string[] = [];
  // The entry being placed right now: on a stop signal its move may have
  // gone through or not; it is checked like every placed entry.
  let moving: string | undefined;
  let journal: MoveJournal = new Map();
  let done = false;
  // Registered before the first wait, so a claim handed over is never
  // without a way back on a stop signal.
  const forget = onSignal(() => takeBackSync());
  try {
    const giveBack = async (): Promise<void> => {
      if (claim !== undefined) await releaseCaseTarget(claim, fs).catch(() => undefined);
    };
    let legacy: Awaited<ReturnType<typeof readCase>>;
    let sourceJson: Uint8Array;
    let signing: ReturnType<typeof plainSigningOf>;
    let secretKey: string | undefined;
    try {
      const check = await checkCase(source, options.lists);
      if (!check.ok && !onlyDeviceFindings(check)) throw new CaseError('broken', check.problem ?? 'the case does not pass its check');
      legacy = await readCase(source);
      sourceJson = new Uint8Array(await readFile(join(source, CASE_FILE)));
      signing = plainSigningOf(sourceJson);
      if (signing !== undefined) {
        if (options.signingPassphrase === undefined) throw new PlainSignError('needs-passphrase', 'a signed case needs its signing passphrase to move');
        secretKey = await openPlainSigningKey(source, legacy.info.caseId, sourceJson, options.signingPassphrase);
        // The move signs the state and pins it anew: never over a log that
        // was rolled back since this device saw it.
        await keyholderPreflight(source, legacy, sourceJson, options.env ?? process.env);
      }
    } catch (error) {
      // A claim handed over is given back when the source is refused.
      await giveBack();
      throw error;
    }
    // The claim is known here the moment its marker exists, so a stop
    // signal while it clears old working folders takes it back too.
    claim ??= await claimCaseTarget(finalTarget, fs, (c) => {
      claim = c;
    });
    const owned: CaseTargetClaim = claim;
    const setAside: string[] = [];
    let result: { events: number; fingerprint?: string };
    try {
      work = join(finalTarget, `${MOVE_PREFIX}${randomUUID()}`);
      await fs.mkdir(work, { mode: 0o700 });
      await fs.writeFile(join(work, INCOMPLETE_MARK), '', { flag: 'wx', mode: 0o644 });
      result = await moveInto(work, setAside, legacy, sourceJson, signing, secretKey);
      journal = await journalOf(work);
      // The entries move up one by one (same file system, never onto an
      // entry that is there: see placeEntry). Each counts as placed before
      // its move starts, so a stop signal while it runs checks it too
      // (taking back removes only what it recognises as the run's own);
      // a name provably taken by someone else is dropped again. Then
      // the working folder goes, and the target's marker goes last.
      for (const name of (await readdir(work)).filter((n) => n !== INCOMPLETE_MARK)) {
        moving = name;
        placed.push(name);
        let renamed: boolean;
        try {
          renamed = await placeEntry(fs, join(work, name), join(finalTarget, name));
        } catch (error) {
          if (error instanceof CaseError && error.reason === 'exists') placed.pop();
          throw error;
        }
        // Placing sets a file's status change time and may give an entry a
        // new number: recorded anew at once, so from here on any later
        // change shows and the run still knows its own entries.
        renewPlaced(fs, journal, join(work, name), join(finalTarget, name), name, renamed);
        moving = undefined;
      }
      await fs.rm(work, { recursive: true, force: true });
      await dropMarker(finalTarget, fs);
      done = true;
    } catch (error) {
      const left = await takeBack(owned, error);
      // Entries not provably the run's stay, are named, and keep the marker.
      if (left.length > 0) throw new CaseError(reasonWith(keepMarker(finalTarget, fs), 'foreign-left'), `${finalTarget}: ${left.join(', ')}`);
      throw moveFailed(error, finalTarget);
    }
    if (result.fingerprint !== undefined) {
      const lines = (await readOcflCase(finalTarget)).lines;
      await writePin(plainPinId(legacy.info.caseId), await pinLocations(finalTarget), pinAt(result.fingerprint, lines, true), options.env ?? process.env, true);
    }
    return { caseId: legacy.info.caseId, members: legacy.members.length, events: result.events, ...(result.fingerprint === undefined ? {} : { fingerprint: result.fingerprint }), setAside };
  } finally {
    forget();
  }

  /**
   * What: Takes back the work of a run that failed: the working folder,
   *   what it placed and made (unchanged, see removeMade), its marker and
   *   the folders it made; returns the entries it left because they are
   *   not provably the run's (or changed since). The marker then stays.
   * Why: A failed run must leave the target as it was, but never remove
   *   what someone else put there.
   * Security/quality: The working folder (random name, made with access
   *   for this user only) is the run's own as a whole; in the target only
   *   journalled entries go. The marker goes only after everything before
   *   it went: if a step fails or an entry is left, the marker stays (every
   *   command refuses the case) and the error names the folder. If the
   *   marker went missing, it is made anew, before the first step and again
   *   before the error; if that fails, or it cannot be checked, the error
   *   says so ("unmarked", "marker-unknown").
   */
  async function takeBack(owned: CaseTargetClaim, cause: unknown): Promise<string[]> {
    const foreign: string[] = [];
    keepMarker(finalTarget, fs);
    try {
      if (work !== undefined) await fs.rm(work, { recursive: true, force: true });
      for (const name of placed) await removeMade(fs, journal, finalTarget, name, foreign, moving);
      if (foreign.length > 0) return foreign;
      await dropMarker(finalTarget, fs);
    } catch (error) {
      throw new CaseError(reasonWith(keepMarker(finalTarget, fs), 'incomplete'), `${finalTarget} (${(cause as Error).message}; taking back failed: ${(error as Error).message})`);
    }
    await removeMadeFolders(owned, fs);
    return foreign;
  }

  /**
   * What: Takes back the run's work when the process is stopped by a
   *   signal: the working folder, what it placed and made (unchanged, see
   *   removeMadeSync), then the marker and the folders it made.
   * Why: Ctrl+C or a terminate signal must not leave part of a case
   *   without its marker; it runs synchronously, as the process ends right
   *   after.
   * Security/quality: A step that throws ends it there, so the marker
   *   stays whenever anything before it could not be removed, and
   *   options.onStopLeft is told so. Entries that are not provably the
   *   run's stay, keep the marker, too, and are passed to
   *   options.onStopLeft, so the user is told. A missing marker is made
   *   anew, as in takeBack. Before the claim nothing of this run is in the
   *   target.
   */
  function takeBackSync(): void {
    if (done || claim === undefined) return;
    const foreign: string[] = [];
    keepMarker(finalTarget, fs);
    try {
      if (work !== undefined) fs.rmSync(work, { recursive: true, force: true });
      for (const name of placed) removeMadeSync(fs, journal, finalTarget, name, foreign, moving);
      if (foreign.length === 0) releaseCaseTargetSync(claim, fs);
    } catch (error) {
      // The user is told so, what else stays, and how the marker stands.
      options.onStopLeft?.(finalTarget, foreign, true, keepMarker(finalTarget, fs));
      throw error;
    }
    if (foreign.length > 0) options.onStopLeft?.(finalTarget, foreign, false, keepMarker(finalTarget, fs));
  }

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
