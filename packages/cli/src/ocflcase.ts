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

import { AsyncLocalStorage } from 'node:async_hooks';
import { createHash, randomUUID } from 'node:crypto';
import { lstat, mkdir, readdir, stat, writeFile } from 'node:fs/promises';
import { basename, dirname, join, relative, resolve, sep } from 'node:path';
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
  type OcflInventory,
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
import { lies, notRealEntries, refuseNotReal, touches } from './caseentries.ts';
import type { MaybeSavedEntry } from './caseformat.ts';
import { CaseError, logMissingError, checkCase, deviceInput, deviceReport, type GuardResult, onlyDeviceFindings, readCase, memberOf, keyholderPreflight, pinHolderLine, plainPinId, pinLocations, proveRegister, refuseNewKey, refuseOtherState, registerProof, type RegisterProof, registerSeqs, keyFileToReport, sharesOfUnread, sharesToReport, signatureError, transferInput, who, type BegunPart, type CaseCheck, type CaseFields, type DeviceOptions, type FinishedStep } from './case.ts';
import { type CaseTargetClaim, INCOMPLETE_MARK, type MarkerState, MOVE_PREFIX, type MoveFs, NODE_MOVE_FS, placeCase, refuseIncomplete } from './caseplace.ts';
import { continuesPin, countingPin, fingerprintOf, normaliseFingerprint, pinAt, readPin, writePin } from './casesign.ts';
import { CASE_README, CaseStore, chainLinePath, deviceFiles, isCaptureObjectPath, isLogObjectPath, isOcflCase, logLinePath, OCFL_LAYOUT, objectId, stampFiles } from './casestore.ts';
import { checkFolder, lineDeviceProblem, type SignedLine } from './check.ts';
import { deviceField, type LineStamper } from './custody.ts';
import { activeDevice, CASE_SIGNATURE_FOLDER, deviceFingerprint } from './device.ts';
import { checkStorageRoot, initStorageRoot, isWhole, MaybeSavedError, NotPlainStoredError, objectDir, OCFL_FOLDER, readHeadFile, readObject, UnreadableError, type BegunObject, type OcflCheck, type VersionSteps } from './ocfl.ts';
import { NotPlainFileError, readFollowed, readPlainFile } from './plainfile.ts';
import { findKeySharesIn, foundNoShares, MAX_SHARE_FILE, shareFiles, type ShareSearch } from './sharesearch.ts';
import { verifyTimeStamp } from './timestamp.ts';
import { checkPlainSignatures, finishSigningKey, giveSigningKey, hasKeyFile, hasSigningField, hasStatementFor, lineNonce, MIN_SIGNING_PASSPHRASE, newPlainSigningKey, openPlainSigningKey, PLAIN_SIGNING_FILE, PlainSignError, plainSigningOf, type SignHooks, signingKeyFileState, type StatementAccess, statementBytes, statementFits } from './plainsign.ts';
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
 * What: Opens the store of a case, unless the case is still being written.
 * Why: Reading a case and finishing a begun step start the same way.
 * Security/quality: A case still being written (or left by a run cut short,
 *   also its working folder) is never taken for a whole one; only the run
 *   that builds it passes "building". A case with a link or a special file
 *   in it is refused unless "evenNotReal" (the check and the report).
 */
async function openWholeStore(dir: string, building: boolean, evenNotReal = building): Promise<CaseStore> {
  if (!evenNotReal) await refuseNotReal(dir);
  if (!building && (basename(resolve(dir)).startsWith(MOVE_PREFIX) || (await lstat(join(dir, INCOMPLETE_MARK)).then(() => true, () => false)))) throw new CaseError('incomplete', dir);
  try {
    return await CaseStore.open(dir);
  } catch {
    throw new CaseError('not-a-case', join(dir, CASE_FILE));
  }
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
 *   incomplete cases applies to reading and writing alike. For "evenNotReal"
 *   see openWholeStore.
 */
export async function readOcflCase(dir: string, options: { readonly building?: boolean; readonly evenNotReal?: boolean } = {}): Promise<OcflCaseState> {
  const store = await openWholeStore(dir, options.building === true, options.building === true || options.evenNotReal === true);
  const caseJson = await readPlainFile(join(dir, CASE_FILE));
  const title = (JSON.parse(new TextDecoder().decode(caseJson)) as { title?: unknown }).title;
  let log: Awaited<ReturnType<CaseStore['log']>>;
  try {
    log = await store.log();
  } catch (error) {
    throw error instanceof UnreadableError ? new CaseError('unreadable', error.path) : new CaseError('broken', (error as Error).message);
  }
  const check = await checkCaseLog(log.lines.join('\n'), store.info.caseId);
  if (log.lines.length > 0 && !check.ok) throw new CaseError('broken', check.problem ?? 'broken');
  return { store, caseJson, ...(typeof title === 'string' ? { title } : {}), lines: log.lines, events: check.events, members: [...check.members], logNames: log.names, readLog: log.read, cursor: { head: log.head } };
}

/**
 * What: Reads a case that is about to be written into, after finishing what
 *   a stopped run left begun in its log or in one of its captures.
 * Why: Such a stop (power cut, killed process) leaves the case unreadable or
 *   a step behind. Nothing is lost, but whoever only reads cannot put it
 *   right; every command that writes therefore starts here.
 * Security/quality: Finishes only what is provably a stopped step of this
 *   tool (see begunVersion), each under its object's lock, and reads the
 *   case afterwards. Anything else stays the error it is, and nothing is
 *   written. A case without any event is refused here, before a capture or
 *   a signing key could be stored in it. What was finished is told at once
 *   (see tellingFinishedSteps), so the user hears of it even if the command
 *   then fails. A step of a capture that cannot be finished is passed over:
 *   it stays as it is, the check names it, and whoever writes into that very
 *   capture asks for it again and is refused. In the log it stops everything.
 */
export async function readForWriting(dir: string): Promise<OcflCaseState> {
  const store = await openWholeStore(dir, false);
  if (await store.finish()) await tellFinished(store);
  const state = await readOcflCase(dir, { evenNotReal: true });
  if (state.lines.length === 0) throw logMissingError(dir, state.caseJson);
  for (const captureId of storedCaptures(state.events)) {
    const finished = await store.finish(captureId).catch((error: unknown) => {
      if (error instanceof CaseError && UNFINISHABLE.has(error.reason)) return false;
      throw error;
    });
    if (finished) await tellFinished(store, captureId);
  }
  return state;
}

/** Why the begun step of an object cannot be finished (see CaseStore.finish). */
const UNFINISHABLE: ReadonlySet<CaseError['reason']> = new Set(['step-damaged', 'newer-steps', 'unreadable']);

/**
 * What: Finishes what a stopped run left begun in one capture, and tells the
 *   running command so.
 * Why: Who writes into a capture must build on all that is stored in it.
 * Security/quality: A step that cannot be finished is an error here, before
 *   a time-stamp is asked for or anything is written (compare readForWriting).
 */
export async function finishCapture(store: CaseStore, captureId: string): Promise<void> {
  if (await store.finish(captureId)) await tellFinished(store, captureId);
}

/** Who is told of finished steps, for the command that is running. */
const finishedListener = new AsyncLocalStorage<(step: FinishedStep) => void>();

/**
 * What: Runs one command and tells "listener" each step of a stopped run
 *   that the command finishes on the way.
 * Why: Many commands write into a case, some in several rounds. Said from
 *   the one place that finishes steps, none of them can forget it.
 * Security/quality: Bound to this command only, also when several run in one
 *   process.
 */
export async function tellingFinishedSteps<T>(listener: (step: FinishedStep) => void, command: () => Promise<T>): Promise<T> {
  return finishedListener.run(listener, command);
}

/**
 * What: Tells the running command which step was just finished in the case
 *   log, or in a capture ("captureId"; "adding" if the log had not taken it
 *   in yet).
 * Why: Without it a new line would seem to appear from nowhere.
 * Security/quality: Reads the finished version only, digest-checked. A line
 *   that cannot be read is left out; it never stops the command.
 */
async function tellFinished(store: CaseStore, captureId?: string, adding = false): Promise<void> {
  const listener = finishedListener.getStore();
  if (listener === undefined) return;
  const inventory = await (captureId === undefined ? store.logInventory() : store.captureInventory(captureId)).catch(() => undefined);
  const saved = inventory === undefined || adding ? {} : await savedLine(store.root, objectId(captureId ?? store.info.logObject), inventory, captureId === undefined ? logLinePath : chainLinePath);
  listener({ part: captureId === undefined ? 'log' : adding ? 'capture' : 'custody', ...(captureId === undefined ? {} : { captureId }), ...saved });
}

/**
 * What: Number and kind of the line that the newest version of an object
 *   added, if it added one.
 * Why: A begun and a finished step are described by the line they hold.
 * Security/quality: Read-only, with the digest checked. The kind is text
 *   from the case; whoever shows it uses known words only.
 */
async function savedLine(root: string, id: string, inventory: OcflInventory, path: (seq: number) => string): Promise<{ seq?: number; action?: string }> {
  for (const [logical, entry] of headFiles(inventory)) {
    const seq = Number(/([1-9][0-9]*)\.[a-z]+$/u.exec(logical)?.[1] ?? 0);
    if (seq < 1 || logical !== path(seq) || !entry.contentPath.startsWith(`${inventory.head}/`)) continue;
    try {
      const action = (JSON.parse(new TextDecoder().decode(await readHeadFile(root, id, inventory, logical))) as { action?: unknown }).action;
      return { seq, ...(typeof action === 'string' ? { action } : {}) };
    } catch {
      return {};
    }
  }
  return {};
}

/**
 * What: Every capture the log ever took in.
 * Why: Removed ones keep their object, so a step can be begun there, too.
 * Security/quality: Pure; from the checked log only.
 */
function storedCaptures(events: readonly CaseEvent[]): Set<string> {
  return new Set(events.filter((e) => e.action === 'added' && e.captureId !== undefined).map((e) => e.captureId as string));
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
 *   - "steps" is told when everything is ready to be stored and how far
 *     storing came (see VersionSteps).
 *   - If storing fails once the line may be saved, the reason is
 *     "maybe-saved": run again, the command could enter it twice.
 */
export async function appendOcflLine(state: OcflCaseState, input: CaseFields, now: Date, stamp?: LineStamper, sign?: { readonly secretKey: string; readonly purpose: 'keyholder-line' | 'state' }, steps: VersionSteps & { readonly ready?: () => Promise<void> } = {}): Promise<LineAdded> {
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
  await steps.ready?.();
  // The log must still be where this state read it: another run that
  // wrote in between makes this step fail instead of replacing its line.
  await state.store.commitLog(files, now, state.cursor.head, steps).catch((error: unknown) => lineMaybeSaved(error, { part: 'log', seq: event.seq, action: event.action }));
  state.cursor.head = nextHead(state.cursor.head);
  state.lines.push(next.line);
  return { event, ...(got === undefined ? (stamp === undefined ? {} : { stampFailed: true as const }) : { stampedAt: got.genTime }) };
}

/**
 * What: Rejects with the reason "maybe-saved" if a line may be in the storage
 *   although storing it failed; every other error passes unchanged.
 * Why: The user must look first and not run the command again. "entry" tells
 *   which line to look for.
 * Security/quality: For the log and for chains of custody. Not for the first
 *   version of a capture, which is simply added again.
 */
export function lineMaybeSaved(error: unknown, entry: MaybeSavedEntry): never {
  if (!(error instanceof MaybeSavedError)) throw error;
  const told = new CaseError('maybe-saved', error.message);
  told.cause = error.cause;
  told.entry = entry;
  throw told;
}

/**
 * What: The error behind "may be saved already".
 * Why: Where the whole target is taken back, or the step is simply done
 *   again, only the real reason helps.
 * Security/quality: Pure.
 */
function withoutMaybe(error: unknown): unknown {
  return error instanceof MaybeSavedError || (error instanceof CaseError && error.reason === 'maybe-saved') ? error.cause : error;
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
 *   the case gets its key as giveSigningKey says, and the first line is
 *   confirmed by a statement in the same version; the pin of this device is
 *   set.
 */
export async function initOcflCase(dir: string, options: { title?: string; actor?: string; performerRole?: PerformerRole; now?: Date; stamp?: LineStamper; signingPassphrase?: string; env?: NodeJS.ProcessEnv; signHooks?: SignHooks } = {}): Promise<{ caseId: string; fingerprint?: string } & LineAdded> {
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
  const state = await readOcflCase(dir);
  const opened: CaseFields = { action: 'opened', ...who(options) };
  if (options.signingPassphrase === undefined) return { caseId, ...(await appendOcflLine(state, opened, now, options.stamp)) };
  const hooks = options.signHooks ?? {};
  const key = await newPlainSigningKey(caseId, state.caseJson, options.signingPassphrase);
  const done = await giveSigningKey(
    dir,
    state.caseJson,
    key,
    'case',
    hooks,
    // The statement is made over case.json as it will be; the lines and the
    // log's head are shared with "state".
    (made, stored) => appendOcflLine({ ...state, caseJson: made.caseJson }, opened, now, options.stamp, { secretKey: made.secretKey, purpose: 'state' }, stepsOf(hooks, stored)),
    async () => writePin(plainPinId(caseId), await pinLocations(dir), pinAt(key.fingerprint, state.lines, true), options.env ?? process.env, true),
  );
  return { caseId, ...done, fingerprint: key.fingerprint };
}

/**
 * What: The steps of storing a statement, as giveSigningKey needs them.
 * Why: It must know from which moment on the statement may be stored; its
 *   tests hold the run at each point.
 * Security/quality: "stored" is called in the same turn as the rename (see
 *   VersionSteps), so the key is never taken back too late.
 */
function stepsOf(hooks: SignHooks, stored: () => void): VersionSteps & { readonly ready: () => Promise<void> } {
  return { ready: async () => hooks.pause?.('sign-statement-made'), mayExist: stored, moved: async () => hooks.pause?.('sign-version-moved'), inventoryPlaced: async () => hooks.pause?.('sign-inventory-placed') };
}

/** Names allowed in a capture's stamp folder ("<id>_custody/"). */
const SIDE_STAMP_NAME = /^([1-9][0-9]{0,8})(\.[2-9])?\.tsr$|^([1-9][0-9]{0,8})\.late\.tsr$|^([1-9][0-9]{0,8})\.dsig$|^device-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json$/u;

/**
 * What: Reads every file of a capture folder (and the files next to it
 *   that belong to it) as logical paths for its object.
 * Why: Taking a capture into a case stores it unchanged.
 * Security/quality: Plain files only (a link or other kind stops it);
 *   side files only by their fixed names. With "upTo" larger files are left
 *   out, for a search that has no use for them.
 */
async function captureFiles(capture: string, withPrivateRecord: boolean, upTo = Infinity): Promise<{ files: Map<string, Uint8Array>; chain?: string; privateLeft: boolean }> {
  const name = basename(capture);
  const side = dirname(capture);
  const files = new Map<string, Uint8Array>();
  const walk = async (dir: string, rel: string): Promise<void> => {
    for (const entry of (await readdir(dir)).sort()) {
      if (entry.startsWith('.')) continue;
      const full = join(dir, entry);
      const info = await lstat(full);
      if (info.isDirectory()) await walk(full, `${rel}/${entry}`);
      else if (info.isFile() && info.size > upTo) continue;
      else if (info.isFile()) files.set(`${rel}/${entry}`, await readPlainFile(full));
      else throw new CaseError('bad-capture', full);
    }
  };
  await walk(capture, name);
  // Links next to a capture outside a case are the user's own choice; in a
  // case they were refused before.
  const beside = (path: string): Promise<Uint8Array | undefined> =>
    readFollowed(path).catch((error: unknown) => {
      if (error instanceof NotPlainFileError) throw new CaseError('bad-capture', path);
      // Only a file that is not there may be left out; one that cannot be read must stop the command.
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      return undefined;
    });
  const chainBytes = await beside(join(side, custodyFileName(name)));
  const chain = chainBytes === undefined ? undefined : Buffer.from(chainBytes).toString('utf8');
  for (const entry of await readdir(join(side, custodyStampFolder(name))).catch(() => [] as string[])) {
    if (!SIDE_STAMP_NAME.test(entry)) continue;
    const full = join(side, custodyStampFolder(name), entry);
    if ((await lstat(full)).isFile()) files.set(`custody/${entry}`, await readPlainFile(full));
  }
  const privatePath = join(side, `${name}_private.json`);
  const hasPrivate = await stat(privatePath).then(() => true, () => false);
  // Leaving it out without a word would lose it; "beside" refuses a pipe and a file that cannot be read.
  const record = withPrivateRecord && hasPrivate ? await beside(privatePath) : undefined;
  if (record !== undefined) files.set(`${name}_private.json`, record);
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
 *   caller to name; a copied capture with a share of a case key among the
 *   files to be stored is refused before anything is written; the original
 *   folder is left as it was.
 */
export async function importCapture(dir: string, capture: string, options: { copied: boolean; actor?: string; performerRole?: PerformerRole; note?: string; now?: Date; stamp?: LineStamper; lists?: TrustedLists; withPrivateRecord?: boolean }): Promise<LineAdded & { privateRecordLeft?: true; chainNotContinued?: 'none' | 'broken'; copiedStampFailed?: number; setAside?: readonly string[] }> {
  const state = await readForWriting(dir);
  if (!(await stat(capture).then((s) => s.isDirectory(), () => false)) || !isBundleFolderName(basename(capture))) throw new CaseError('bad-capture', capture);
  const result = await checkFolder(capture, undefined, options.lists);
  if (!result.ok) throw new CaseError('bad-capture', capture);
  const member = await memberOf(capture);
  if (state.members.some((m) => m.captureId === member.captureId)) throw new CaseError('duplicate', member.captureId);
  if (state.members.some((m) => m.folder === member.folder)) throw new CaseError('duplicate', member.folder);
  const now = options.now ?? new Date();
  // Stored by a run that stopped before the log took it in.
  if (await state.store.finish(member.captureId)) await tellFinished(state.store, member.captureId, true);
  const stored = await state.store.captureInventory(member.captureId);
  const taken = await captureFiles(capture, options.withPrivateRecord === true);
  // Storage never forgets a file, so a key share must not get into it.
  const shares = options.copied ? findKeySharesIn(taken.files) : undefined;
  if (shares !== undefined && !foundNoShares(shares)) throw new CaseError('key-share', shareFiles(shares));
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
  await state.store.commitCapture(member.captureId, files, now, null).catch((error: unknown) => Promise.reject(withoutMaybe(error)));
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
  const state = await readForWriting(dir);
  return appendOcflLine(state, await transferInput({ caseId: state.store.info.caseId, lines: state.lines, events: state.events }, action, options), options.now ?? new Date(), options.stamp);
}

/**
 * What: Records that a capture leaves the case, or a note.
 * Why: "case remove" and "case note".
 * Security/quality: Nothing in the storage is removed (OCFL): the capture's
 *   object stays, the log says it left; the check then expects that.
 */
export async function ocflRemoveOrNote(dir: string, action: 'removed' | 'note', options: { which?: string; actor?: string; performerRole?: PerformerRole; note?: string; now?: Date; stamp?: LineStamper }): Promise<LineAdded> {
  const state = await readForWriting(dir);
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
  if (sig.problems.length > 0) throw signatureError(sig, state.store.dir);
  const pin = (await readPin(plainPinId(state.store.info.caseId), await pinLocations(state.store.dir), env)).pin;
  if (pin !== undefined && (pin.fingerprint !== sig.fingerprint || !continuesPin(pin, state.lines))) throw new CaseError('broken', 'the case does not continue the state this device saw last (rolled back, replaced or other key)');
}

/**
 * What: The statements of a case stored in OCFL, as a statement source.
 * Why: The signature check reads statements the same way from both
 *   layouts.
 * Security/quality: Only "signatures/<name>" of the log object's head,
 *   read digest-checked. The signing key file lies in the case folder.
 */
export function statementSource(state: Pick<OcflCaseState, 'logNames' | 'readLog' | 'store'>): StatementAccess {
  return {
    names: () => Promise.resolve(state.logNames.filter((n) => n.startsWith('signatures/')).map((n) => n.slice('signatures/'.length)).filter((n) => !n.includes('/'))),
    read: (name) => state.readLog(`signatures/${name}`),
    keyFile: () => hasKeyFile(state.store.dir),
    keyFileState: (caseId) => signingKeyFileState(state.store.dir, caseId),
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
  const state = await readForWriting(dir);
  // Traces of a key that was taken out are named, not answered with "no key".
  if (!hasSigningField(state.caseJson)) await preflight(state, options.env ?? process.env);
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
 *   statement. A step of the log that a stopped run left begun is finished
 *   first; then a key such a run left is finished instead of making another
 *   ("finished", see finishSigningKey).
 */
export async function ocflSign(dir: string, passphrase: string, now: Date = new Date(), env: NodeJS.ProcessEnv = process.env, hooks: SignHooks = {}): Promise<{ fingerprint: string; seq: number; created: boolean; finished?: true }> {
  const state = await readForWriting(dir);
  const caseId = state.store.info.caseId;
  const seq = state.lines.length;
  const statement = `signatures/${seq}.json`;
  const remember = async (fingerprint: string): Promise<void> => writePin(plainPinId(caseId), await pinLocations(dir), pinAt(fingerprint, state.lines, true), env);
  if (plainSigningOf(state.caseJson) === undefined) {
    if (hasSigningField(state.caseJson)) throw new PlainSignError('damaged', join(dir, CASE_FILE));
    const source = statementSource(state);
    const keyholderSeqs = registerSeqs(state.events);
    const found = await checkPlainSignatures(source, caseId, state.lines, state.caseJson, keyholderSeqs, { stored: true });
    if (found.problems.length > 0) {
      const check = async (key: { readonly fingerprint: string; readonly caseJson: Uint8Array }): Promise<void> => {
        await refuseOtherState(caseId, dir, key.fingerprint, state.lines, env);
        await assertNoStorageOddities({ ...state, caseJson: key.caseJson });
      };
      const fingerprint = await finishSigningKey(dir, { source, caseId, lines: state.lines, caseJson: state.caseJson, keyholderSeqs }, passphrase, hooks, check, remember);
      return { fingerprint, seq, created: false, finished: true };
    }
    await refuseNewKey(caseId, keyholderSeqs, env);
    await assertNoStorageOddities(state);
    const key = await newPlainSigningKey(caseId, state.caseJson, passphrase);
    const store = async (made: { readonly secretKey: string; readonly caseJson: Uint8Array }, stored: () => void): Promise<void> => {
      const files = new Map([[statement, statementBytes(caseId, state.lines, made.caseJson, made.secretKey, iso(now), 'state')]]);
      const steps = stepsOf(hooks, stored);
      await steps.ready();
      await state.store.commitLog(files, now, state.cursor.head, steps);
    };
    await giveSigningKey(dir, state.caseJson, key, 'key', hooks, store, () => remember(key.fingerprint));
    return { fingerprint: key.fingerprint, seq, created: true };
  }
  const secretKey = await openPlainSigningKey(dir, caseId, state.caseJson, passphrase);
  await preflight(state, env);
  const signing = plainSigningOf(state.caseJson) as NonNullable<ReturnType<typeof plainSigningOf>>;
  if (!(await hasStatementFor(statementSource(state), caseId, state.lines, signing.publicKey))) {
    await assertNoStorageOddities(state);
    await state.store.commitLog(new Map([[statement, statementBytes(caseId, state.lines, state.caseJson, secretKey, iso(now), 'state')]]), now, state.cursor.head);
  }
  const fingerprint = fingerprintOf(caseId, signing);
  await remember(fingerprint);
  return { fingerprint, seq, created: false };
}

/**
 * What: Checks a case stored in OCFL before this device writes into it.
 * Why: Same protection as guardPlainCase for the folder layout.
 * Security/quality: See guardPlainCase.
 */
export async function guardOcflCase(dir: string, options: { expectedFingerprint?: string; replacePin?: boolean; highRisk?: boolean; env?: NodeJS.ProcessEnv; copyOf?: string; compareOnly?: boolean } = {}): Promise<GuardResult> {
  const env = options.env ?? process.env;
  // A private copy, or a check that must leave no trace, only reads.
  const state = await (options.copyOf === undefined && options.compareOnly !== true ? readForWriting : readOcflCase)(dir);
  // A copy to encrypt was only read; a case without any event is no case.
  if (state.lines.length === 0) throw logMissingError(dir, state.caseJson);
  const locations = await pinLocations(options.copyOf ?? dir);
  const known = await readPin(plainPinId(state.store.info.caseId), locations, env);
  const given = options.expectedFingerprint === undefined ? undefined : normaliseFingerprint(options.expectedFingerprint);
  let later: Pick<GuardResult, 'remember'> = {};
  if (options.replacePin === true && given === undefined) throw new CaseError('broken', 'a new pin needs the case fingerprint (--case-fingerprint)');
  if (plainSigningOf(state.caseJson) === undefined) {
    if (hasSigningField(state.caseJson)) throw new CaseError('broken', 'case.json names a signing key of the wrong form');
    if (given !== undefined) throw new CaseError('broken', 'a case fingerprint was given, but the case has no signing key');
    if (known.pin !== undefined) throw new CaseError('broken', 'this device knows the case as signed, but it has no signing key now');
    const traces = await checkPlainSignatures(statementSource(state), state.store.info.caseId, state.lines, state.caseJson, registerSeqs(state.events), { stored: true });
    if (traces.problems.length > 0) throw signatureError(traces, options.copyOf ?? dir, options.compareOnly);
  } else {
    const sig = await checkPlainSignatures(statementSource(state), state.store.info.caseId, state.lines, state.caseJson, registerSeqs(state.events), { stored: true });
    if (sig.problems.length > 0) throw signatureError(sig, options.copyOf ?? dir, options.compareOnly);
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
 *   so it is cheap enough to run before every write. What cannot be read is
 *   no oddity, nor is a statement that is missing or changed: the storage
 *   check names it. In the log it is an error unless "lenient"; a chain that
 *   cannot be read is passed over.
 */
export async function storageOddities(state: OcflCaseState, lenient = false): Promise<{ strange: string[]; orphans: string[] }> {
  const strange: string[] = [];
  const orphans: string[] = [];
  for (const name of state.logNames) if (!isLogObjectPath(name)) strange.push(`case log: ${name}`);
  const signing = plainSigningOf(state.caseJson);
  const fits = async (name: string, seq: number, line: string, publicKey: string): Promise<boolean> => {
    try {
      return await statementFits(await state.readLog(name), state.store.info.caseId, seq, line, publicKey);
    } catch (error) {
      if (lenient) return true;
      throw error;
    }
  };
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
      (statementSeq !== undefined && line !== undefined && signing !== undefined && !(await fits(name, Number(statementSeq), line, signing.publicKey))) ||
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
    const chain = await state.store.chain(captureId).catch((error: unknown) => (error instanceof UnreadableError ? undefined : ([] as string[])));
    if (chain === undefined) continue;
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
 *   as part of the case (case check reports it), so it does not block. If
 *   the only such file is the statement of a key whose making was cut short,
 *   the reason is "sign-first": "case sign" puts that right.
 */
export async function assertNoStorageOddities(state: OcflCaseState): Promise<void> {
  const { strange, orphans } = await storageOddities(state);
  if (strange.length + orphans.length === 0) return;
  if (strange.length === 0 && orphans.length === 1 && plainSigningOf(state.caseJson) === undefined) {
    const sig = await checkPlainSignatures(statementSource(state), state.store.info.caseId, state.lines, state.caseJson, registerSeqs(state.events), { stored: true });
    if (sig.canFinish === true) throw signatureError(sig, state.store.dir);
  }
  throw new CaseError('storage-findings', [...strange, ...orphans].join(', '));
}

/**
 * What: The topmost folder that holds nothing but the given empty object
 *   folder.
 * Why: The folders above an object are made with it. If the user deletes the
 *   object folder, they must not stay behind empty.
 * Security/quality: Read-only. Never the storage root itself, and never a
 *   folder that holds anything else.
 */
async function emptyFrom(root: string, folder: string): Promise<string> {
  let top = folder;
  for (let up = dirname(top); up !== root && up.startsWith(`${root}${sep}`); up = dirname(up)) {
    if ((await readdir(up)).length !== 1) break;
    top = up;
  }
  return top;
}

/** How this tool names the objects of its storage. */
const OBJECT_ID = /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;

/**
 * What: The fields of a check about steps a stopped run left begun, about
 *   steps that are not whole, and about captures whose files are gone.
 * Why: The advice differs. A line of the log or of a chain that is already
 *   saved must not be entered again; a capture that is stored but not in the
 *   log may be added again, if need be from its folder in the storage.
 * Security/quality: Read-only. Lines are read with their digest checked. The
 *   folder in the storage is named only if every file in it is as stored, and
 *   an empty one only if it holds nothing but the object declaration.
 *   "takenIn" is missing if the log cannot be read; then only a first version
 *   counts as a new capture, and an empty folder is not named, because the
 *   log might name its capture. If the log is missing or its own last step is
 *   not whole ("log"), no capture is called begun: the log could have named
 *   it, and adding it again would hide that events are lost. The same holds
 *   if the log could not be read or its root inventory is further behind.
 */
async function begunFields(root: string, storage: Pick<OcflCheck, 'begun' | 'damaged' | 'unreadable' | 'newer'>, logObject: string | undefined, log: { readonly takenIn?: ReadonlySet<string>; readonly unlisted?: readonly string[]; readonly missing?: boolean } = {}): Promise<Pick<CaseCheck, 'begunStep' | 'begunIn' | 'damagedStep' | 'filesLost' | 'unreadable' | 'newerSteps'>> {
  const { takenIn } = log;
  const lost: string[] = [];
  const captures = log.missing !== true && ![...storage.damaged, ...storage.unreadable, ...storage.newer].some((d) => logObject !== undefined && d.id === objectId(logObject));
  const found: BegunPart[] = [];
  const line = async (o: BegunObject, path: (seq: number) => string): Promise<{ seq?: number; action?: string }> => (o.inventory === undefined ? {} : savedLine(root, o.id, o.inventory, path));
  const stored = async (o: BegunObject): Promise<{ stored?: string; complete?: true }> => {
    if (o.inventory === undefined || !(await isWhole(root, o.id, o.inventory))) return {};
    const { head } = o.inventory;
    const files = [...headFiles(o.inventory)].filter(([p]) => p.includes('/') && !p.startsWith('custody/'));
    const names = new Set(files.map(([p]) => p.slice(0, p.indexOf('/'))));
    // Two files with the same bytes are stored once: then the folder in the
    // storage lacks one of them and cannot be added as it is.
    return names.size === 1 && files.every(([p, e]) => e.contentPath === `${head}/content/${p}`) ? { complete: true, stored: join(o.folder, head, 'content', [...names][0] as string) } : { complete: true };
  };
  for (const o of storage.begun) {
    // Any other identifier is not one of this tool; the storage check names it.
    if (!OBJECT_ID.test(o.id)) continue;
    const captureId = o.id.replace(/^urn:uuid:/u, '');
    // An empty log object holds nothing to finish; that is "logMissing".
    if (logObject !== undefined && o.id === objectId(logObject) && o.inventory === undefined) continue;
    if (logObject !== undefined && o.id === objectId(logObject)) found.push({ part: 'log', ...(await line(o, logLinePath)) });
    else if (o.inventory === undefined && takenIn?.has(captureId) === true) lost.push(captureId);
    else if (takenIn === undefined ? o.inventory !== undefined && o.inventory.head !== 'v1' : takenIn.has(captureId)) found.push({ part: 'custody', captureId, ...(await line(o, chainLinePath)) });
    else if (captures && (o.inventory !== undefined || takenIn !== undefined)) found.push({ part: 'capture', captureId, ...(o.inventory !== undefined ? await stored(o) : { empty: await emptyFrom(root, o.folder) }) });
  }
  // Stored completely, but the log does not name it.
  for (const id of captures ? (log.unlisted ?? []) : []) {
    if (!OBJECT_ID.test(id) || storage.begun.some((o) => o.id === id)) continue;
    const inventory = await readObject(root, id, '').catch(() => undefined);
    if (inventory?.head !== 'v1') continue;
    const at = await stored({ id, folder: await objectDir(root, id), inventory });
    if (at.complete === true) found.push({ part: 'capture', captureId: id.replace(/^urn:uuid:/u, ''), ...at });
  }
  return { ...(found.length === 0 ? {} : { begunStep: true, begunIn: found }), ...(storage.damaged.length === 0 ? {} : { damagedStep: storage.damaged.map((d) => d.detail) }), ...(lost.length === 0 ? {} : { filesLost: lost }), ...(storage.unreadable.length === 0 ? {} : { unreadable: storage.unreadable.map((u) => u.path) }), ...(storage.newer.length === 0 ? {} : { newerSteps: storage.newer.map((n) => n.folder) }) };
}

/**
 * What: Tells whether lines of the log lie behind an entry that is not real.
 *   Statements, stamps and device signatures in the same object do not count.
 * Why: The case report prints the lines. From another place they are not
 *   safely the lines of this case, so there is nothing sure to print; a
 *   damaged statement is a finding the report can show.
 * Security/quality: Compares paths only; what is on, above or in the folder
 *   of the lines counts, and so does the inventory that names them.
 */
export async function linesNotReal(dir: string, found: readonly string[]): Promise<boolean> {
  const store = await openWholeStore(dir, false, true);
  const folder = await objectDir(store.root, objectId(store.info.logObject));
  return found.some((path) => {
    if (lies([path], folder)) return true;
    if (!lies([folder], path)) return false;
    const [, content, part] = relative(folder, path).split(sep);
    return content !== 'content' || part === undefined || part === 'log';
  });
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
 *   (nothing is ever deleted) and are not expected among the members. A
 *   member with a file that cannot be read is named as that only: nobody can
 *   say whether it is whole.
 */
export async function checkOcflCase(dir: string, lists?: TrustedLists, expectedFingerprint?: string): Promise<CaseCheck> {
  const empty = { events: 0, members: 0, missing: [], unlisted: [], changed: [], invalid: [], stamps: { valid: 0, invalid: 0 } };
  const found = await notRealEntries(dir);
  const notReal = found.length === 0 ? {} : { notReal: found };
  const store = await openWholeStore(dir, false, true).catch(() => undefined);
  const logFolder = store === undefined ? join(dir, CASE_FILE) : await objectDir(store.root, objectId(store.info.logObject));
  // Without case.json or the log itself nothing else can be judged.
  if (lies(found, join(dir, CASE_FILE)) || lies(found, logFolder)) return { ...empty, ok: false, ...notReal, restUnchecked: true, ...(await sharesOfUnread(dir)) };
  let state: OcflCaseState;
  try {
    state = await readOcflCase(dir, { evenNotReal: true });
    // An empty log is no finding if part of it lies behind a link.
    if (state.lines.length === 0 && touches(found, logFolder)) throw new CaseError('not-real', found.join(', '));
  } catch (error) {
    if (error instanceof CaseError && error.reason === 'incomplete') return { ...empty, ok: false, ...notReal, incomplete: true, problem: `not written completely (marker .incomplete): ${error.message}`, ...(await sharesOfUnread(dir)) };
    // The storage is only looked at to say whether a stopped run is the cause.
    const root = join(dir, OCFL_FOLDER);
    // A log that cannot be read is no finding if the storage cannot even be
    // listed; that error says more.
    const unread = error instanceof CaseError && error.reason === 'unreadable';
    const seen: Pick<OcflCheck, 'begun' | 'damaged' | 'unreadable' | 'newer'> = await checkStorageRoot(root).catch((e: unknown) => (unread ? Promise.reject(e as Error) : { begun: [], damaged: [], unreadable: [], newer: [] }));
    const logObject = store?.info.logObject;
    const behindLink = touches(found, logFolder);
    const logMissing = !behindLink && logObject !== undefined && seen.begun.some((o) => o.id === objectId(logObject) && o.inventory === undefined);
    return { ...empty, ok: false, ...notReal, ...(behindLink ? {} : { problem: error instanceof CaseError ? `${error.reason}: ${error.message}` : (error as Error).message }), ...(logMissing ? { logMissing } : {}), ...(error instanceof CaseError && error.reason === 'not-a-case' ? {} : { restUnchecked: true as const }), ...(await begunFields(root, seen, logObject, { missing: logMissing })), ...(await sharesOfUnread(dir)) };
  }
  // A case whose storage folder is gone (deleted, or left by a run cut
  // short) is a finding of the check, not an error reading the folder.
  if (!((await lstat(state.store.root).catch(() => undefined))?.isDirectory() ?? false)) return { ...empty, ok: false, storageMissing: state.store.root, ...(await sharesOfUnread(dir)) };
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
  const { strange, orphans } = await storageOddities(state, true);
  const unread = new Set(storage.unreadable.map((u) => u.id));
  const partlyChecked: string[] = [];
  for (const m of state.members) {
    if (unread.has(objectId(m.captureId)) || touches(found, await objectDir(state.store.root, objectId(m.captureId)))) {
      partlyChecked.push(m.folder);
      continue;
    }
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
  // Each statement nobody could look at must show up as a finding, whoever
  // else looks at the storage; otherwise the case would pass unsigned.
  const unreadStatements: string[] = [];
  const signatures = await checkPlainSignatures(statementSource(state), state.store.info.caseId, state.lines, state.caseJson, registerSeqs(state.events), {
    stored: true,
    unread: (name, error) => {
      if (error instanceof NotPlainStoredError) {
        if (!lies(found, error.path)) found.push(error.path);
      } else if (!(error instanceof UnreadableError && storage.unreadable.some((u) => u.path === error.path))) unreadStatements.push(error instanceof UnreadableError ? error.message : `signatures/${name}: ${(error as Error).message}`);
    },
  });
  const fingerprintProblem = expectedFingerprint !== undefined && signatures.fingerprint !== normaliseFingerprint(expectedFingerprint);
  const keyShares = await sharesToReport(dir);
  const lastEvent = state.events[state.events.length - 1];
  const storageProblems = [...storage.problems, ...unreadStatements, ...strange.map((x) => `not a file this tool writes: ${x}`), ...orphans.map((x) => `belongs to no line: ${x}`)];
  // Every case has at least the event "opened", so an empty log means that
  // files were deleted or not copied, whatever else is still there.
  const logMissing = state.lines.length === 0;
  const ok =
    found.length === 0 && !logMissing && storageProblems.length === 0 && storage.damaged.length === 0 && missing.length === 0 && unlisted.length === 0 && changed.length === 0 && invalid.length === 0 && bad === 0 && custodyMismatch.size === 0 &&
    devices.problems.length === 0 && signatures.problems.length === 0 && !fingerprintProblem;
  return {
    ok,
    caseId: state.store.info.caseId,
    events: state.events.length,
    members: state.members.length,
    ...(lastEvent === undefined ? {} : { root: lastEvent.root }),
    ...(found.length === 0 ? {} : { notReal: found }),
    ...(partlyChecked.length === 0 ? {} : { partlyChecked }),
    missing,
    unlisted,
    changed,
    invalid,
    stamps: { valid, invalid: bad, ...(last === undefined ? {} : { last }), ...(extraInvalid === 0 ? {} : { extraInvalid }), ...(chainInvalid === 0 ? {} : { chainInvalid }) },
    ...(await begunFields(state.store.root, storage, state.store.info.logObject, { takenIn, unlisted, missing: logMissing })),
    storage: { objects: storage.objects.length, problems: storageProblems, ...(strange.length === 0 ? {} : { strange }), ...(orphans.length === 0 ? {} : { orphans }) },
    ...(custodyMismatch.size === 0 ? {} : { custodyMismatch: [...custodyMismatch] }),
    ...((pairs.openHandovers ?? []).length === 0 ? {} : { openHandovers: pairs.openHandovers }),
    ...(hints.length === 0 ? {} : { roleHints: hints }),
    ...(devices.signedLines === 0 && devices.registered === 0 && devices.problems.length === 0 ? {} : { devices }),
    ...(signatures.fingerprint === undefined && signatures.problems.length === 0 && signatures.unconfirmedRegister === undefined ? {} : { signatures }),
    ...(logMissing ? { logMissing } : {}),
    ...(await keyFileToReport(dir, state.store.info.caseId, state.caseJson)),
    ...(keyShares === undefined ? {} : { keyShares }),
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
  const state = await readForWriting(dir);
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
  const selectors = await readPlainFile(join(dir, SELECTORS_FILE)).catch(() => undefined);
  if (selectors !== undefined) await put(SELECTORS_FILE, selectors);
}

/**
 * What: What belongs to a case stored in OCFL at the top of its folder.
 * Why: The private copy a case is encrypted from takes exactly this.
 * Security/quality: "casekey" goes along so the copy is checked like the
 *   case itself: a key file is the trace of a key taken out of case.json.
 *   It never gets into the encrypted case (materialiseCase leaves it out).
 */
export const OCFL_ROOT_ENTRIES: ReadonlySet<string> = new Set([CASE_FILE, 'ocfl', 'casekey', SELECTORS_FILE, INCOMPLETE_MARK]);

/**
 * What: Searches what would be stored of the members of a case in the folder
 *   layout for shares of a case key; nothing if there are none.
 * Why: Moving a case must not write a share where it can never be deleted.
 * Security/quality: Looks at exactly the files captureFiles would take, small
 *   ones only, one member after the other. "captures" names the members.
 */
async function sharesInMembers(source: string, members: readonly CaseMember[]): Promise<ShareSearch | undefined> {
  const files = new Map<string, Uint8Array>();
  const captures: string[] = [];
  for (const m of members) {
    const small = [...(await captureFiles(join(source, m.folder), true, MAX_SHARE_FILE)).files].filter(([name, data]) => !foundNoShares(findKeySharesIn(new Map([[name, data]]))));
    if (small.length > 0) captures.push(m.folder);
    for (const [name, data] of small) files.set(name.startsWith('custody/') ? `${custodyStampFolder(m.folder)}/${name.slice('custody/'.length)}` : name, data);
  }
  return files.size === 0 ? undefined : { ...findKeySharesIn(files), captures };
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
 *   - A folder marked ".incomplete" and a case that is already in the
 *     storage are refused first, but not when opening.
 *   - Members with a share of a case key are refused before anything is
 *     written, because storage never forgets a file; with
 *     options.allowKeyShares (opening an encrypted case must not fail on it)
 *     they are taken and returned in "keyShares" for a warning.
 *   - options.fs replaces the file system steps in tests only (MoveFs).
 */
export async function importLegacyCase(source: string, target: string, options: { lists?: TrustedLists; signingPassphrase?: string; now?: Date; env?: NodeJS.ProcessEnv; note?: string; fs?: MoveFs; allowKeyShares?: boolean; claimed?: CaseTargetClaim; onStopLeft?: (target: string, left: readonly string[], incomplete: boolean, marker: MarkerState) => void } = {}): Promise<{ caseId: string; members: number; events: number; fingerprint?: string; setAside: readonly string[]; keyShares?: ShareSearch }> {
  // Not when opening: the copy just decrypted is no case the user could have moved.
  if (options.allowKeyShares !== true) {
    await refuseNotReal(source);
    // The marker belongs to the newer storage only; an older case is checked in full below.
    if (await isOcflCase(source)) {
      await refuseIncomplete(source);
      throw new CaseError('moved-already', source);
    }
  }
  const fs = options.fs ?? NODE_MOVE_FS;
  const finalTarget = resolve(target);
  const setAside: string[] = [];
  let keyShares: ShareSearch | undefined;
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
      // A folder that is no case, or a case without a log, gives its own reason here.
      const legacy = check.problem === undefined || check.problem.startsWith('not-a-case') ? await readCase(source) : undefined;
      // An opening works on a temporary folder the user cannot check.
      if (legacy === undefined || (!check.ok && !onlyDeviceFindings(check))) throw options.allowKeyShares === true ? new CaseError('broken', check.problem ?? 'the case does not pass its check') : new CaseError('not-passed', source);
      const shares = await sharesInMembers(source, legacy.members);
      if (shares !== undefined && options.allowKeyShares !== true) throw new CaseError('key-share-move', shareFiles(shares));
      keyShares = shares;
      const sourceJson = await readPlainFile(join(source, CASE_FILE));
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
    // A failure takes everything back, so nothing "may be saved".
    (work) => moveInto(work, setAside, taken().legacy, taken().sourceJson, taken().signing, taken().secretKey).catch((error: unknown) => Promise.reject(withoutMaybe(error))),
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
  return { caseId: legacy.info.caseId, members: legacy.members.length, events: result.events, ...(result.fingerprint === undefined ? {} : { fingerprint: result.fingerprint }), setAside, ...(keyShares === undefined ? {} : { keyShares }) };

  async function moveInto(target: string, setAside: string[], legacy: Awaited<ReturnType<typeof readCase>>, sourceJson: Uint8Array, signing: ReturnType<typeof plainSigningOf>, secretKey: string | undefined): Promise<{ events: number; fingerprint?: string }> {
  const now = options.now ?? new Date();
  const info = { ...(JSON.parse(new TextDecoder().decode(sourceJson)) as Record<string, unknown>), layout: OCFL_LAYOUT, logObject: randomUUID() };
  await fs.writeFile(join(target, CASE_FILE), `${JSON.stringify(info, null, 2)}\n`, { flag: 'wx', mode: 0o644 });
  await fs.writeFile(join(target, CASE_README), CASE_README_TEXT, { flag: 'wx', mode: 0o644 });
  await initStorageRoot(join(target, OCFL_FOLDER));
  if (signing !== undefined) {
    await mkdir(join(target, 'casekey'), { recursive: true });
    await writeFile(join(target, PLAIN_SIGNING_FILE), await readPlainFile(join(source, PLAIN_SIGNING_FILE)), { flag: 'wx', mode: 0o644 });
  }
  const store = await CaseStore.open(target);
  const optional = async (rel: string): Promise<Uint8Array | undefined> => readPlainFile(join(source, ...rel.split('/'))).catch(() => undefined);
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
