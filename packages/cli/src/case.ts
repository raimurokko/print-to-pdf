/**
 * What: Case files (Akten) on disk: open a case, take captures into it,
 *   record removals and notes, check the whole case, and build and check
 *   inclusion proofs for single captures. Each event of "case-log.jsonl" can
 *   carry its own RFC 3161 time-stamp in "case-log/<seq>.tsr".
 * Why: A case must show that it held exactly these captures at a given
 *   time: a capture taken out or slipped in later becomes visible, and one
 *   capture can be handed over with a proof that it belonged to the case
 *   (the log, root and proofs are built in core/caselog.ts).
 * Security/quality: A case is one folder that holds its captures, their
 *   custody chains and its log, so it can be copied, encrypted or checked
 *   as a whole. Captures are only taken in after they pass the folder check;
 *   "add" copies and never moves or changes the original; "remove" only
 *   records the event and deletes nothing. Every append re-reads and checks
 *   the log first, so a damaged log is never extended.
 */
import { createHash, randomUUID } from 'node:crypto';
import { appendFile, cp, lstat, mkdir, readdir, realpath, stat, writeFile } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import {
  buildCaseProof,
  CASE_FILE,
  CASE_LOG_FILE,
  CASE_STAMP_FOLDER,
  checkCaseLog,
  checkCustody,
  custodyFileName,
  custodyStampFolder,
  custodyStampName,
  formatIsoWithOffset,
  isBundleFolderName,
  isDeviceId,
  localOffsetMinutes,
  MANIFEST_NAME,
  MAX_EVENT_STAMPS,
  nextCaseLine,
  nextCustodyLine,
  roleHints,
  deviceRegister,
  deviceStanding,
  TIMESTAMP_NAME,
  TOOL_NAME,
  TOOL_VERSION,
  verifyCaseProof,
  type CaseAction,
  type CaseEvent,
  type CaseMember,
  type CaseProof,
  type CaseProofProblem,
  type CustodyEvent,
  type LineRef,
  type PerformerRole,
  type DeviceKind,
  type DeviceRecord,
  type RevokeReason,
  type RoleHint,
} from '@print-to-pdf/core';
import { lies, notRealEntries, refuseNotReal, touches } from './caseentries.ts';
import { checkFolder, lineDeviceProblem, openCapture, type SignedLine } from './check.ts';
import { deviceField, stampCustodyLine, writeLineStamps, type LineStamper } from './custody.ts';
import { activeDevice, CASE_SIGNATURE_FOLDER, deviceFingerprint, deviceRecordName, lineSignatureName, withLineSignature } from './device.ts';
import { CaseError, CryptError } from './caseformat.ts';
import { continuesPin, countingPin, fingerprintOf, normaliseFingerprint, pinAt, readPin, SIGNATURES, writePin } from './casesign.ts';
import { checkPlainSignatures, dropStatement, finishSigningKey, giveSigningKey, hasKeyFile, hasSigningField, hasStatementFor, lineNonce, MIN_SIGNING_PASSPHRASE, newPlainSigningKey, openPlainSigningKey, PlainSignError, plainSigningOf, type SignHooks, signingKeyFileState, signLogState, type PlainSignatureCheck, KEY_WITHOUT_EVENT, keyFileShape, keyFolderBlocked, keyFolderLinked, SIGNATURE_WRONG, type SigningKeyFileState } from './plainsign.ts';
import { isReadFault, UnreadableError } from './ocfl.ts';
import { readFollowed, readPlainFile, readPlainText } from './plainfile.ts';
import { findKeyShares, foundNoShares, type ShareSearch } from './sharesearch.ts';
import { verifyTimeStamp } from './timestamp.ts';
import type { TrustedLists } from './trustedlist.ts';

// The error class lives with the other shared parts, so modules that case.ts
// itself needs can use it, too.
export { CaseError } from './caseformat.ts';

/** Contents of case.json. */
export interface CaseInfo {
  readonly schema: 'print-to-pdf/case';
  readonly schemaVersion: 1;
  readonly caseId: string;
  readonly title?: string;
  readonly createdAt: string;
  readonly tool: { readonly name: string; readonly version: string };
}

/** Current time as ISO 8601 with offset. */
export function iso(now: Date): string {
  return formatIsoWithOffset(now, localOffsetMinutes(now));
}

/**
 * What: Reads case.json and the log, and checks the log.
 * Why: Every operation starts from a known-good state.
 * Security/quality: Refuses folders that are not cases, damaged logs and a
 *   log without any event. Only what reads and reports asks for such a case
 *   too ("emptyLog"), to say what else is wrong with it. The same goes for a
 *   case with a link or a special file in it ("evenNotReal").
 */
export async function readCase(dir: string, options: { readonly emptyLog?: boolean; readonly evenNotReal?: boolean } = {}): Promise<{ info: CaseInfo; lines: string[]; members: CaseMember[]; events: readonly CaseEvent[] }> {
  if (options.evenNotReal !== true) await refuseNotReal(dir);
  let info: CaseInfo;
  try {
    info = JSON.parse(await readPlainText(join(dir, CASE_FILE))) as CaseInfo;
  } catch {
    throw new CaseError('not-a-case', join(dir, CASE_FILE));
  }
  if (info.schema !== 'print-to-pdf/case') throw new CaseError('not-a-case', join(dir, CASE_FILE));
  const text = await readPlainText(join(dir, CASE_LOG_FILE)).catch(() => '');
  if (text.trim() === '') {
    if (options.emptyLog === true) return { info, lines: [], members: [], events: [] };
    throw logMissingError(dir, await readPlainFile(join(dir, CASE_FILE)));
  }
  const check = await checkCaseLog(text, info.caseId);
  if (!check.ok) throw new CaseError('broken', check.problem ?? 'broken');
  return { info, lines: text.split('\n').filter((l) => l !== ''), members: [...check.members], events: check.events };
}

/** The fields of a new case log line that the caller chooses. */
export type CaseFields = Omit<Parameters<typeof nextCaseLine>[2], 'at' | 'caseId'>;

/**
 * What: Appends one event and, if asked, time-stamps it.
 * Why: One place writes log lines and their stamps.
 * Security/quality: The stamp file is created new (never overwritten).
 */
async function append(dir: string, state: Awaited<ReturnType<typeof readCase>>, input: CaseFields, now: Date, stamp?: LineStamper, keyholder?: { readonly secretKey: string }): Promise<{ event: CaseEvent; stampedAt?: Date; stampFailed?: true }> {
  // With a device key, the line names the device and is signed before it
  // is written (see device.ts). A key-holder line also carries a random
  // value and gets its case statement before it is written.
  const device = activeDevice()?.record.deviceId;
  // A device the case has revoked writes nothing more into it.
  if (device !== undefined && deviceRegister(state.events).devices.get(device)?.revoked !== undefined) throw new CaseError('bad-device', `${device} is revoked in this case`);
  const next = await nextCaseLine(state.lines[state.lines.length - 1], state.members, {
    ...input,
    ...(device === undefined ? {} : { device }),
    ...(keyholder === undefined ? {} : { nonce: lineNonce() }),
    at: iso(now),
    caseId: state.info.caseId,
  });
  const event = JSON.parse(next.line) as CaseEvent;
  const statement = keyholder === undefined ? undefined : await signLogState(dir, state.info.caseId, [...state.lines, next.line], await readPlainFile(join(dir, CASE_FILE)), keyholder.secretKey, iso(now), 'keyholder-line');
  try {
    await withLineSignature(join(dir, CASE_SIGNATURE_FOLDER), event.seq, next.line, () => appendFile(join(dir, CASE_LOG_FILE), `${next.line}\n`, { mode: 0o644 }));
  } catch (error) {
    if (statement !== undefined) await dropStatement(statement);
    throw error;
  }
  if (stamp === undefined) return { event };
  const got = await stamp(new TextEncoder().encode(next.line));
  if (got === undefined) return { event, stampFailed: true };
  await writeLineStamps(join(dir, CASE_STAMP_FOLDER), event.seq, got);
  return { event, stampedAt: got.genTime };
}

/**
 * What: Appends one line to a plain case log, signed by the active device
 *   if there is one, without a time-stamp.
 * Why: A rekeyed case records where it came from in its own log before it
 *   is locked again; the plain copy used for that is temporary.
 * Security/quality: The log is read and checked first (readCase); the line
 *   is built by the core like every other line; a revoked device is
 *   refused (see append).
 */
export async function appendToPlainLog(dir: string, input: CaseFields, now: Date = new Date()): Promise<CaseEvent> {
  return (await append(dir, await readCase(dir), input, now)).event;
}

/**
 * What: The last line of a capture's chain in the case, as a reference.
 * Why: "added" and "custody" events name the chain's head, so the stamped
 *   case log fixes how far the chain had come.
 * Security/quality: The chain is checked against the capture first; a
 *   missing or broken chain gives no reference (and the check of the
 *   capture reports it).
 */
async function chainHead(dir: string, folder: string, captureId: string): Promise<LineRef | undefined> {
  const text = await readPlainText(join(dir, custodyFileName(folder))).catch(() => undefined);
  if (text === undefined) return undefined;
  const check = await checkCustody(text, { captureId });
  const last = check.events[check.events.length - 1];
  return check.ok && last !== undefined ? { seq: last.seq, sha256: last.sha256 } : undefined;
}

/**
 * What: The actor and role parts of an event, if given.
 * Why: Opening, adding, removing and notes take them the same way.
 * Security/quality: Never adds a name or role on its own; the role is
 *   checked again when the line is built (nextCaseLine).
 */
export function who(options: { readonly actor?: string; readonly performerRole?: PerformerRole }): { actor?: string; performerRole?: PerformerRole } {
  return { ...(options.actor === undefined ? {} : { actor: options.actor }), ...(options.performerRole === undefined ? {} : { performerRole: options.performerRole }) };
}

/**
 * What: Opens a new case in an empty or new folder.
 * Why: The first event fixes the case's identity and time.
 * Security/quality: Refuses a folder that already holds files, so an
 *   existing case or collection is never overwritten. The pin of a signed
 *   case goes to the configuration "env" names (the process environment
 *   when none is given), so callers and tests choose where it is kept.
 *   With a signing passphrase the case gets its key as giveSigningKey says.
 */
export async function initCase(dir: string, options: { title?: string; actor?: string; performerRole?: PerformerRole; now?: Date; stamp?: LineStamper; signingPassphrase?: string; env?: NodeJS.ProcessEnv; signHooks?: SignHooks } = {}): Promise<{ caseId: string; event: CaseEvent; stampedAt?: Date; stampFailed?: true; fingerprint?: string }> {
  await mkdir(dir, { recursive: true });
  if ((await readdir(dir)).some((n) => !n.startsWith('.'))) throw new CaseError('exists', dir);
  const now = options.now ?? new Date();
  const title = options.title?.trim().slice(0, 200);
  const info: CaseInfo = {
    schema: 'print-to-pdf/case',
    schemaVersion: 1,
    caseId: randomUUID(),
    ...(title === undefined || title === '' ? {} : { title }),
    createdAt: iso(now),
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
  };
  if (options.signingPassphrase !== undefined && [...options.signingPassphrase].length < MIN_SIGNING_PASSPHRASE) throw new PlainSignError('weak-passphrase', String(MIN_SIGNING_PASSPHRASE));
  await writeFile(join(dir, CASE_FILE), `${JSON.stringify(info, null, 2)}\n`, { flag: 'wx', mode: 0o644 });
  const open = (): ReturnType<typeof append> => append(dir, { info, lines: [], members: [], events: [] }, { action: 'opened', ...who(options) }, now, options.stamp);
  if (options.signingPassphrase === undefined) return { caseId: info.caseId, ...(await open()) };
  // With a signing passphrase the case gets its key at once, and the first
  // line is confirmed by a statement.
  const before = await readPlainFile(join(dir, CASE_FILE));
  const key = await newPlainSigningKey(info.caseId, before, options.signingPassphrase);
  let lines: readonly string[] = [];
  const done = await giveSigningKey(
    dir,
    before,
    key,
    'case',
    options.signHooks ?? {},
    async (made, stored) => {
      const opened = await open();
      lines = (await readCase(dir)).lines;
      await options.signHooks?.pause?.('sign-statement-made');
      await signLogState(dir, info.caseId, lines, made.caseJson, made.secretKey, iso(now), 'state', stored);
      return opened;
    },
    async () => writePin(plainPinId(info.caseId), await pinLocations(dir), pinAt(key.fingerprint, lines, true), options.env ?? process.env, true),
  );
  return { caseId: info.caseId, ...done, fingerprint: key.fingerprint };
}

/**
 * What: Signs the current state of a plain case, giving it a signing key
 *   first if it has none.
 * Why: "case sign" on a plain case: key holders confirm the log as it is,
 *   including lines added without the key.
 * Security/quality: The case must pass the log check; an existing key is
 *   opened and checked against case.json. Never "repairs": with signature
 *   problems (a register line without its own statement, a changed
 *   case.json) or a state that does not continue this device's pin,
 *   nothing is signed. The pin of this device is updated and marked
 *   verified (key holders know their own case). A case this device knows
 *   as signed never gets a new key: the old one was taken out, and a new
 *   key would hide that. A key a stopped run left is finished instead
 *   ("finished", see finishSigningKey).
 */
export async function signPlainCase(dir: string, passphrase: string, now: Date = new Date(), env: NodeJS.ProcessEnv = process.env, hooks: SignHooks = {}): Promise<{ fingerprint: string; seq: number; created: boolean; finished?: true }> {
  const state = await readCase(dir);
  const caseId = state.info.caseId;
  const caseJson = await readPlainFile(join(dir, CASE_FILE));
  const remember = async (fingerprint: string): Promise<void> => writePin(plainPinId(caseId), await pinLocations(dir), pinAt(fingerprint, state.lines, true), env);
  if (plainSigningOf(caseJson) === undefined) {
    if (hasSigningField(caseJson)) throw new PlainSignError('damaged', join(dir, CASE_FILE));
    const keyholderSeqs = registerSeqs(state.events);
    const found = await checkPlainSignatures(dir, caseId, state.lines, caseJson, keyholderSeqs);
    if (found.problems.length > 0) {
      const fingerprint = await finishSigningKey(dir, { source: dir, caseId, lines: state.lines, caseJson, keyholderSeqs }, passphrase, hooks, async (key) => refuseOtherState(caseId, dir, key.fingerprint, state.lines, env), remember);
      return { fingerprint, seq: state.lines.length, created: false, finished: true };
    }
    await refuseNewKey(caseId, keyholderSeqs, env);
    const key = await newPlainSigningKey(caseId, caseJson, passphrase);
    await giveSigningKey(
      dir,
      caseJson,
      key,
      'key',
      hooks,
      async (made, stored) => {
        await hooks.pause?.('sign-statement-made');
        await signLogState(dir, caseId, state.lines, made.caseJson, made.secretKey, iso(now), 'state', stored);
      },
      () => remember(key.fingerprint),
    );
    return { fingerprint: key.fingerprint, seq: state.lines.length, created: true };
  }
  const secretKey = await openPlainSigningKey(dir, caseId, caseJson, passphrase);
  await keyholderPreflight(dir, state, caseJson, env);
  const signing = plainSigningOf(caseJson) as NonNullable<ReturnType<typeof plainSigningOf>>;
  if (!(await hasStatementFor(dir, state.info.caseId, state.lines, signing.publicKey))) await signLogState(dir, state.info.caseId, state.lines, caseJson, secretKey, iso(now), 'state');
  const fingerprint = fingerprintOf(caseId, signing);
  await remember(fingerprint);
  return { fingerprint, seq: state.lines.length, created: false };
}

/**
 * What: Refuses to give a case its first signing key if it has device
 *   register lines, or this device knows it as signed.
 * Why: Everything that speaks against a key is found before its first file
 *   is written. A key made now must not bless register lines nobody could
 *   sign.
 * Security/quality: Reads only. Used for both layouts.
 */
export async function refuseNewKey(caseId: string, keyholderSeqs: readonly number[], env: NodeJS.ProcessEnv): Promise<void> {
  await refuseLostKey(caseId, env);
  if (keyholderSeqs.length > 0) throw new CaseError('broken', 'the case has device register lines without a signing key; only the case they came from can confirm them');
}

/**
 * What: Refuses to finish a signing key if this device remembers another
 *   state of the case.
 * Why: After a run that was really stopped nothing is remembered yet, or
 *   exactly this key and a state the log continues.
 * Security/quality: Called before anything is written; a damaged pin store
 *   refuses, too (readPin). A state that does not fit is one of the
 *   conditions for finishing, so the reason is the same as for the others.
 *   Used for both layouts.
 */
export async function refuseOtherState(caseId: string, dir: string, fingerprint: string, lines: readonly string[], env: NodeJS.ProcessEnv): Promise<void> {
  const pin = (await readPin(plainPinId(caseId), await pinLocations(dir), env)).pin;
  if (pin !== undefined && (pin.fingerprint !== fingerprint || !continuesPin(pin, lines))) throw new PlainSignError('key-field-removed', `${dir}: the case does not continue the state this device saw last (rolled back, replaced or other key)`);
}

/**
 * What: Refuses a case without a signing key that this device pinned as
 *   signed.
 * Why: "case sign" makes a key for a case that has none. If the key was
 *   taken out (together with statements and register lines), a new one,
 *   pinned as verified, would make the changed case look right again.
 * Security/quality: Reads the pin before any key is made; a damaged pin
 *   store refuses, too (readPin). Used for both layouts.
 */
export async function refuseLostKey(caseId: string, env: NodeJS.ProcessEnv): Promise<void> {
  if ((await readPin(plainPinId(caseId), [], env)).pin !== undefined) throw new CaseError('broken', 'this device knows the case as signed, but it has no signing key now');
}

/**
 * What: Stores the state after a key-holder line as this device's pin.
 * Why: Otherwise a copy from before a revocation, put back in place, would
 *   still continue the remembered state and pass as the current case.
 * Security/quality: Called once the line is written and after the case was
 *   checked against the old pin; the key holder opened the signing key, so
 *   the pin counts as verified. If storing fails, the line stands (it is
 *   signed and complete) and the reason is given back for the user.
 */
export async function pinHolderLine(dir: string, caseId: string, caseJson: Uint8Array, lines: readonly string[], env: NodeJS.ProcessEnv): Promise<{ pinFailed?: string }> {
  const signing = plainSigningOf(caseJson) as NonNullable<ReturnType<typeof plainSigningOf>>;
  try {
    await writePin(plainPinId(caseId), await pinLocations(dir), pinAt(fingerprintOf(caseId, signing), lines, true), env);
    return {};
  } catch (error) {
    return { pinFailed: (error as Error).message };
  }
}

/**
 * What: The error that refuses a step because of the case's signature.
 * Why: The log itself is whole then, so the user must not read that it is
 *   damaged; and if making the key was only cut short, "case sign" finishes
 *   it ("sign-first").
 * Security/quality: Before encrypting ("compareOnly") the reason is the case
 *   itself, not a refused step. The findings stay in English here; whoever
 *   shows them translates.
 */
export function signatureError(sig: PlainSignatureCheck, dir: string, compareOnly = false): CaseError {
  if (sig.canFinish === true) return new CaseError('sign-first', dir);
  return compareOnly ? new CaseError('not-intact', sig.problems.join('; ')) : new CaseError('broken', `${SIGNATURE_WRONG}${sig.problems.join('; ')}`);
}

/**
 * What: Checks a signed plain case before a key holder signs anything in
 *   it.
 * Why: Signing over a forged register line or a rolled-back log would make
 *   it look clean; key holders must see the problem instead.
 * Security/quality: Refuses on any signature problem and when the log does
 *   not continue this device's pin (other fingerprint or shorter or
 *   changed log); leftovers alone do not stop it.
 */
export async function keyholderPreflight(dir: string, state: Awaited<ReturnType<typeof readCase>>, caseJson: Uint8Array, env: NodeJS.ProcessEnv): Promise<void> {
  const sig = await checkPlainSignatures(dir, state.info.caseId, state.lines, caseJson, registerSeqs(state.events));
  if (sig.problems.length > 0) throw signatureError(sig, dir);
  const pin = (await readPin(plainPinId(state.info.caseId), await pinLocations(dir), env)).pin;
  if (pin !== undefined && (pin.fingerprint !== sig.fingerprint || !continuesPin(pin, state.lines))) throw new CaseError('broken', 'the case does not continue the state this device saw last (rolled back, replaced, other key, or the old case that stayed after "case migrate")');
}

/** Line numbers of the device register lines of a case log. */
export function registerSeqs(events: readonly CaseEvent[]): number[] {
  return events.filter((e) => e.action === 'device-added' || e.action === 'device-revoked').map((e) => e.seq);
}

/**
 * What: The folder names under which a case is pinned: as given and as
 *   resolved.
 * Why: The same case must be found again whichever way it is reached
 *   (relative path, link).
 * Security/quality: Resolving a link that no longer exists falls back to
 *   the plain resolved path.
 */
export async function pinLocations(dir: string): Promise<string[]> {
  return [...new Set([resolve(dir), await realpath(dir).catch(() => resolve(dir))])];
}

/**
 * What: Registers a device in a plain case or revokes one.
 * Why: The device register says which devices may sign lines of this case
 *   (deliberate, by key holders only).
 * Security/quality:
 *   - Key-holder lines: the signing key must open, and the statement is
 *     made for exactly the new line before it is written.
 *   - Registering needs the device's fingerprint typed back (--confirm),
 *     so nobody registers a key they did not compare.
 *   - The core refuses a device registered twice, a key used twice, and
 *     revoking an unknown or revoked device.
 *   - The new state becomes this device's pin (see pinHolderLine).
 */
export async function caseDevice(
  dir: string,
  action: 'add' | 'revoke',
  options: DeviceOptions & { passphrase: string; now?: Date; stamp?: LineStamper; env?: NodeJS.ProcessEnv },
): Promise<{ event: CaseEvent; stampedAt?: Date; stampFailed?: true; fingerprint?: string; pinFailed?: string }> {
  const state = await readCase(dir);
  const caseJson = await readPlainFile(join(dir, CASE_FILE));
  // Traces of a key that was taken out are named, not answered with "no key".
  if (!hasSigningField(caseJson)) await keyholderPreflight(dir, state, caseJson, options.env ?? process.env);
  const secretKey = await openPlainSigningKey(dir, state.info.caseId, caseJson, options.passphrase);
  await keyholderPreflight(dir, state, caseJson, options.env ?? process.env);
  const { input, fingerprint } = deviceInput(state.events, action, options);
  const done = await append(dir, state, input, options.now ?? new Date(), options.stamp, { secretKey });
  const pinned = await pinHolderLine(dir, state.info.caseId, caseJson, (await readCase(dir)).lines.slice(0, done.event.seq), options.env ?? process.env);
  return { ...done, ...pinned, ...(fingerprint === undefined ? {} : { fingerprint }) };
}

/** What a device registration or revocation is given. */
export interface DeviceOptions {
  readonly record?: DeviceRecord;
  readonly confirm?: string;
  readonly kinds?: readonly DeviceKind[];
  readonly label?: string;
  readonly person?: string;
  readonly deviceId?: string;
  readonly reason?: RevokeReason;
  readonly actor?: string;
  readonly performerRole?: PerformerRole;
  readonly note?: string;
}

/**
 * What: Builds the fields of a device registration or revocation from the
 *   events of a checked case log.
 * Why: Plain and encrypted cases keep the same device register by the same
 *   rules; only the way the line is signed and stored differs.
 * Security/quality: Registering needs the device's fingerprint typed back
 *   (--confirm), so nobody registers a key they did not compare; a device
 *   registered twice, or revoking an unknown or revoked one, is refused
 *   here and again by the core.
 */
export function deviceInput(events: readonly CaseEvent[], action: 'add' | 'revoke', options: DeviceOptions): { input: CaseFields; fingerprint?: string } {
  const register = deviceRegister(events).devices;
  if (action === 'add') {
    const record = options.record;
    if (record === undefined) throw new CaseError('bad-device', 'no device record');
    const fingerprint = deviceFingerprint(record);
    if (options.confirm === undefined || normaliseDeviceFingerprint(options.confirm) !== fingerprint) throw new CaseError('confirm-device', fingerprint);
    if (register.has(record.deviceId)) throw new CaseError('bad-device', `${record.deviceId} is already registered`);
    const entry = { deviceId: record.deviceId, alg: record.alg, publicKey: record.publicKey, kinds: [...(options.kinds ?? ['capture'])], ...(options.label === undefined ? {} : { label: options.label }) };
    return { input: { action: 'device-added', ...who(options), ...(options.note === undefined ? {} : { note: options.note }), registeredDevice: entry, ...(options.person === undefined ? {} : { target: options.person }) }, fingerprint };
  }
  const id = options.deviceId;
  if (id === undefined || !register.has(id)) throw new CaseError('bad-device', `${id ?? ''} is not registered`);
  if (register.get(id)?.revoked !== undefined) throw new CaseError('bad-device', `${id} is already revoked`);
  return { input: { action: 'device-revoked', ...who(options), ...(options.note === undefined ? {} : { note: options.note }), revokedDevice: id, reason: options.reason ?? 'other' } };
}

/** What a guard found: whether this device is not registered in the case and, with "compareOnly", the step that remembers the state. */
export interface GuardResult {
  readonly unregistered?: true;
  readonly remember?: () => Promise<void>;
}

/**
 * What: Checks a plain case before this device writes into it (capture
 *   with --case, custody of a capture in the case).
 * Why: The same protection as for encrypted cases where the case has a
 *   signing key: the signatures must hold, the fingerprint must be the
 *   pinned or given one, and the log must continue what this device saw
 *   last. A device the case has revoked writes nothing more.
 * Security/quality:
 *   - Fails closed on a damaged pin store or bad signatures.
 *   - A case this device pinned as signed must still be signed: taking
 *     the key out of case.json (or breaking its form) is refused, as is a
 *     given fingerprint for a case without a key. Any other trace of a key
 *     (its file, a statement) in a case that names none is refused as well.
 *   - First contact without a given fingerprint pins it (trust on first
 *     use); at the high-risk level the fingerprint must be given; a new
 *     pin (--replace-pin) needs the fingerprint.
 *   - For a private copy, "copyOf" names the case folder, so the pin
 *     store never remembers a temporary folder.
 *   - With "compareOnly" nothing is stored; the caller gets "remember" and
 *     calls it once its work is done, so a refused run leaves no trace.
 *   - Returns "unregistered" when this device signs but is not in the
 *     register (a hint; refused at the high-risk level).
 */
export async function guardPlainCase(dir: string, options: { expectedFingerprint?: string; replacePin?: boolean; highRisk?: boolean; env?: NodeJS.ProcessEnv; copyOf?: string; compareOnly?: boolean } = {}): Promise<GuardResult> {
  const env = options.env ?? process.env;
  const state = await readCase(dir);
  const caseJson = await readPlainFile(join(dir, CASE_FILE));
  const locations = await pinLocations(options.copyOf ?? dir);
  // The pin is read whether or not the case still names a key: removing
  // the key from case.json must not switch the checks off.
  const known = await readPin(plainPinId(state.info.caseId), locations, env);
  const given = options.expectedFingerprint === undefined ? undefined : normaliseFingerprint(options.expectedFingerprint);
  let later: Pick<GuardResult, 'remember'> = {};
  if (options.replacePin === true && given === undefined) throw new CaseError('broken', 'a new pin needs the case fingerprint (--case-fingerprint)');
  if (plainSigningOf(caseJson) === undefined) {
    if (hasSigningField(caseJson)) throw new CaseError('broken', 'case.json names a signing key of the wrong form');
    if (given !== undefined) throw new CaseError('broken', 'a case fingerprint was given, but the case has no signing key');
    if (known.pin !== undefined) throw new CaseError('broken', 'this device knows the case as signed, but it has no signing key now');
    const traces = await checkPlainSignatures(dir, state.info.caseId, state.lines, caseJson, registerSeqs(state.events));
    if (traces.problems.length > 0) throw signatureError(traces, options.copyOf ?? dir, options.compareOnly);
  } else {
    const sig = await checkPlainSignatures(dir, state.info.caseId, state.lines, caseJson, registerSeqs(state.events));
    if (sig.problems.length > 0) throw signatureError(sig, options.copyOf ?? dir, options.compareOnly);
    const fingerprint = sig.fingerprint as string;
    if (given !== undefined && given !== fingerprint) throw new CaseError('broken', `fingerprint ${fingerprint}, expected ${given}`);
    const pin = countingPin(known.pin, given, options.replacePin);
    if (pin !== undefined && pin.fingerprint !== fingerprint) throw new CaseError('broken', `fingerprint ${fingerprint}, pinned ${pin.fingerprint}`);
    if (pin !== undefined && !continuesPin(pin, state.lines)) throw new CaseError('broken', 'the case log was rolled back or replaced since this device last saw it, or this is the old case that stayed after "case migrate"');
    if (pin === undefined && given === undefined && options.highRisk === true) throw new CaseError('broken', 'at this protection level the case fingerprint must be given (--case-fingerprint)');
    const remember = (): Promise<void> => writePin(plainPinId(state.info.caseId), locations, pinAt(fingerprint, state.lines, given !== undefined), env, options.replacePin === true && pin === undefined);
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
 * What: Names the log lines whose device register was found confirmed: the
 *   case, how many lines from the start, and their hash.
 * Why: The confirmation is found at the source, the encrypting works on a
 *   private copy without the signing key; this carries the result over.
 * Security/quality: Internal only, never read from a file, an option or
 *   the environment. It counts for exactly these lines (see proofCovers).
 */
export interface RegisterProof {
  readonly caseId: string;
  readonly lines: number;
  readonly sha256: string;
}

/**
 * What: Makes the proof for the log lines given.
 * Why: Used after a check that confirmed every register line in them.
 * Security/quality: Only call it after such a check; it checks nothing.
 */
export function registerProof(caseId: string, lines: readonly string[]): RegisterProof {
  return { caseId, lines: lines.length, sha256: createHash('sha256').update(lines.map((l) => `${l}\n`).join('')).digest('hex') };
}

/**
 * What: Tells whether a proof covers all register lines of a log.
 * Why: The log about to be locked must be the one that was checked; lines
 *   may only have been added after it, and no register line among them.
 * Security/quality: Compares the case, the hash of the checked lines and
 *   the number of each register line; any difference means "no".
 */
export function proofCovers(proof: RegisterProof, caseId: string, lines: readonly string[], register: readonly number[]): boolean {
  if (proof.caseId !== caseId || lines.length < proof.lines) return false;
  return registerProof(caseId, lines.slice(0, proof.lines)).sha256 === proof.sha256 && register.every((seq) => seq <= proof.lines);
}

/**
 * What: Confirms the device register of an unencrypted case, or refuses.
 * Why: Before its register lines go into a new encrypted case, which signs
 *   them under a new key. The same rule holds for both layouts.
 * Security/quality:
 *   - The case's own signature check must have no problem; it demands a
 *     valid key-holder statement for every register line.
 *   - The signing key must be anchored: its fingerprint given by the user,
 *     or known on this device as verified (case made or signed here, or
 *     given before). A key only seen at first contact is not enough:
 *     whoever can write to the storage can add a key of their own together
 *     with a well-signed register line.
 *   - A fingerprint this device remembers must be the same and the log must
 *     continue the state seen last, unless the user replaces it on purpose.
 *   - Whether a case without a key is an opened working copy is read from
 *     its log; that only chooses the wording, both are refused.
 */
export async function proveRegister(
  source: { readonly caseId: string; readonly lines: readonly string[]; readonly events: readonly CaseEvent[]; readonly signatures: PlainSignatureCheck },
  anchor: { readonly caseFingerprint?: string; readonly replacePin?: boolean },
  env: NodeJS.ProcessEnv,
): Promise<RegisterProof> {
  const { caseId, lines, events, signatures } = source;
  if (signatures.problems.length > 0) throw new CaseError('broken', signatures.problems.join('; '));
  const fingerprint = signatures.fingerprint;
  if (fingerprint === undefined) {
    const copy = events.some((e) => e.action === 'opened-read' || e.action === 'rekeyed' || e.action === 'shares-created');
    throw new CryptError(copy ? 'register-working-copy' : 'register-unconfirmed', registerSeqs(events).join(', '));
  }
  const given = anchor.caseFingerprint === undefined ? undefined : normaliseFingerprint(anchor.caseFingerprint);
  if (given !== undefined && given !== fingerprint) throw new CaseError('broken', `fingerprint ${fingerprint}, expected ${given}`);
  const pin = countingPin((await readPin(plainPinId(caseId), [], env)).pin, given, anchor.replacePin);
  if (pin !== undefined && pin.fingerprint !== fingerprint) throw new CaseError('broken', `fingerprint ${fingerprint}, pinned ${pin.fingerprint}`);
  if (pin !== undefined && !continuesPin(pin, lines)) throw new CaseError('broken', 'the case log was rolled back or replaced since this device last saw it');
  if (given === undefined && pin?.verified !== true) throw new CryptError('register-not-anchored', fingerprint);
  return registerProof(caseId, lines);
}

/**
 * What: proveRegister for a case in the folder layout.
 * Why: A case in the folder layout keeps its signing key and statements in
 *   the private copy, so the copy itself can be asked.
 * Security/quality: Checks the statements against the very lines given
 *   (the ones that will be locked), not against a second reading.
 */
export async function proveFolderRegister(dir: string, state: Pick<Awaited<ReturnType<typeof readCase>>, 'info' | 'lines' | 'events'>, anchor: { readonly caseFingerprint?: string; readonly replacePin?: boolean }, env: NodeJS.ProcessEnv): Promise<RegisterProof> {
  const caseJson = await readPlainFile(join(dir, CASE_FILE));
  const signatures = await checkPlainSignatures(dir, state.info.caseId, state.lines, caseJson, registerSeqs(state.events));
  return proveRegister({ caseId: state.info.caseId, lines: state.lines, events: state.events, signatures }, anchor, env);
}

/**
 * What: The key under which this device pins an unencrypted case.
 * Why: An encrypted copy of the case keeps the case identifier but has its
 *   own signing key and seal; the two pins must never meet, or one would
 *   look like a replaced or rolled-back version of the other.
 * Security/quality: A fixed prefix, so no case identifier can collide.
 */
export function plainPinId(caseId: string): string {
  return `plain:${caseId}`;
}

/**
 * What: Brings a device fingerprint the user typed into the printed form.
 * Why: Fingerprints are read out or copied from paper, with other case,
 *   spaces or missing dashes.
 * Security/quality: Only case, spaces and dashes are tolerated; the
 *   comparison afterwards is exact.
 */
function normaliseDeviceFingerprint(text: string): string {
  const core = text.toLowerCase().replace(/[\s-]/gu, '').replace(/^ptpdfp1/u, '');
  return `ptp-dfp1-${core.match(/.{1,4}/gu)?.join('-') ?? core}`;
}

/**
 * What: Reads identifier and manifest hash of a capture folder.
 * Why: These two values form the capture's leaf in the Merkle tree.
 * Security/quality: Untrusted file; only the two values are used. "read" is
 *   changed only for a capture outside a case, which may hold links.
 */
export async function memberOf(folder: string, read: (path: string) => Promise<Uint8Array> = readPlainFile): Promise<CaseMember> {
  let manifest: Buffer;
  try {
    manifest = Buffer.from(await read(join(folder, MANIFEST_NAME)));
  } catch {
    throw new CaseError('bad-capture', folder);
  }
  const captureId = (JSON.parse(manifest.toString('utf8')) as { captureId?: unknown }).captureId;
  if (typeof captureId !== 'string') throw new CaseError('bad-capture', folder);
  return { captureId, manifestSha256: createHash('sha256').update(manifest).digest('hex'), folder: basename(folder) };
}

/**
 * What: Records a capture that was saved straight into the case.
 * Why: "--case" saves into the case folder; this adds the log line.
 * Security/quality: The capture must already lie inside the case.
 */
export async function recordCaptured(dir: string, folderName: string, options: { actor?: string; performerRole?: PerformerRole; now?: Date; stamp?: LineStamper } = {}): Promise<{ event: CaseEvent; stampedAt?: Date; stampFailed?: true }> {
  const state = await readCase(dir);
  const member = await memberOf(join(dir, folderName));
  const custodyHead = await chainHead(dir, folderName, member.captureId);
  return append(dir, state, { action: 'added', member, ...who(options), ...(custodyHead === undefined ? {} : { custodyHead }) }, options.now ?? new Date(), options.stamp);
}

/**
 * What: Takes an existing capture folder into the case as a copy, with its
 *   chain of custody next to it; the private record only when asked for.
 * Why: Captures made before the case existed can still be collected. An
 *   unencrypted case is passed on as it is, so a private record inside it
 *   (computer, user, network, possibly real name and IP) would travel with
 *   it; that must be a conscious choice.
 * Security/quality: The capture must pass the folder check first; the
 *   copy must not overwrite anything; the original is left as it is. A
 *   private record left behind is reported, so the user knows it exists.
 */
export async function addToCase(dir: string, capture: string, options: { actor?: string; performerRole?: PerformerRole; note?: string; now?: Date; stamp?: LineStamper; lists?: TrustedLists; withPrivateRecord?: boolean } = {}): Promise<{ event: CaseEvent; stampedAt?: Date; stampFailed?: true; privateRecordLeft?: true; chainNotContinued?: 'none' | 'broken'; copiedStampFailed?: number }> {
  const state = await readCase(dir);
  if (!(await stat(capture).then((s) => s.isDirectory(), () => false))) throw new CaseError('bad-capture', capture);
  const result = await checkFolder(capture, undefined, options.lists);
  if (!result.ok) throw new CaseError('bad-capture', capture);
  const member = await memberOf(capture);
  if (state.members.some((m) => m.captureId === member.captureId)) throw new CaseError('duplicate', member.captureId);
  const name = basename(capture);
  await cp(capture, join(dir, name), { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true });
  const side = dirname(capture);
  const exists = (p: string) => stat(p).then(() => true, () => false);
  for (const extra of [custodyFileName(name), custodyStampFolder(name), ...(options.withPrivateRecord === true ? [`${name}_private.json`] : [])]) {
    if (await exists(join(side, extra))) await cp(join(side, extra), join(dir, extra), { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true });
  }
  const privateRecordLeft = options.withPrivateRecord !== true && (await exists(join(side, `${name}_private.json`)));
  const now = options.now ?? new Date();
  // The copy continues the chain with "copied" (to this case); the event
  // in the case log then names that line as the chain's head.
  const copied = await continueCopiedChain(dir, name, member, state.info.caseId, now, options);
  const head = 'head' in copied ? copied.head : undefined;
  const added = await append(dir, state, { action: 'added', member, ...who(options), ...(options.note === undefined ? {} : { note: options.note }), ...(head === undefined ? {} : { custodyHead: head }) }, now, options.stamp);
  return {
    ...added,
    ...(privateRecordLeft ? { privateRecordLeft: true as const } : {}),
    ...('missing' in copied ? { chainNotContinued: copied.missing } : {}),
    ...('head' in copied && copied.stampFailed === true ? { copiedStampFailed: copied.head.seq } : {}),
  };
}

/**
 * What: Appends "copied" to the chain that was copied into the case.
 * Why: The chain must show that the capture moved into this case and when;
 *   the original's chain is left as it was, like the original itself.
 * Security/quality: Only an intact chain of this very capture is
 *   continued; the line names the case as target and the copy's manifest
 *   as result. Captures without a chain get none (a chain begun today
 *   would claim a "captured" that is not true).
 */
async function continueCopiedChain(dir: string, name: string, member: CaseMember, caseId: string, now: Date, options: { actor?: string; performerRole?: PerformerRole; stamp?: LineStamper }): Promise<{ head: LineRef; stampFailed?: true } | { missing: 'none' | 'broken'; stampFailed?: undefined }> {
  const file = join(dir, custodyFileName(name));
  const text = await readPlainText(file).catch(() => undefined);
  if (text === undefined) return { missing: 'none' };
  const check = await checkCustody(text, { captureId: member.captureId });
  if (!check.ok) return { missing: 'broken' };
  const lines = text.split('\n').filter((l) => l !== '');
  const tsr = await readPlainFile(join(dir, name, TIMESTAMP_NAME)).catch(() => undefined);
  const line = await nextCustodyLine(lines[lines.length - 1], {
    at: iso(now),
    captureId: member.captureId,
    action: 'copied',
    ...who(options),
    target: `case ${caseId}`,
    manifestSha256: member.manifestSha256,
    ...(tsr === undefined ? {} : { timestampSha256: createHash('sha256').update(tsr).digest('hex') }),
    resultSha256: member.manifestSha256,
    ...deviceField(),
  });
  const event = JSON.parse(line) as CustodyEvent;
  await withLineSignature(join(dir, custodyStampFolder(name)), event.seq, line, () => appendFile(file, `${line}\n`, { mode: 0o644 }));
  const stampFailed = options.stamp !== undefined && (await stampCustodyLine(dir, name, event.seq, line, options.stamp)) === undefined;
  return { head: { seq: event.seq, sha256: event.sha256 }, ...(stampFailed ? { stampFailed: true as const } : {}) };
}

/**
 * What: Records in the case log that a member's chain moved on.
 * Why: Called after "print-to-pdf custody" on a capture inside a case, so
 *   the case log (stamped, and the Merkle history) anchors the chain too.
 * Security/quality: Only for unencrypted cases that hold the capture; the
 *   log is read and checked before the line is written.
 */
export async function recordChainHead(dir: string, captureId: string, head: LineRef, now: Date, stamp?: LineStamper): Promise<{ seq: number; stampedAt?: Date; stampFailed?: true } | undefined> {
  // A damaged log throws here, so the caller reports that the case was
  // not updated instead of staying silent.
  const state = await readCase(dir);
  if (!state.members.some((m) => m.captureId === captureId)) return undefined;
  const r = await append(dir, state, { action: 'custody', captureId, custodyHead: head }, now, stamp);
  return { seq: r.event.seq, ...(r.stampedAt === undefined ? {} : { stampedAt: r.stampedAt }), ...(r.stampFailed === undefined ? {} : { stampFailed: true }) };
}

/**
 * What: Records a hand-over of the whole case, its receipt, or a change of
 *   roles.
 * Why: Who had the case, and who was meant to do what, must be in the
 *   stamped log. A local tool cannot enforce roles; it records them and
 *   "case check" shows where they were not kept.
 * Security/quality: A receipt names the open hand-over it answers (the
 *   only open one unless a number is given); role changes need a person
 *   and one of the fixed roles. The core refuses anything else.
 */
export async function caseTransfer(
  dir: string,
  action: 'handed-over' | 'received' | 'role-assigned' | 'role-revoked',
  options: { actor?: string; performerRole?: PerformerRole; note?: string; target?: string; location?: string; answers?: number; now?: Date; stamp?: LineStamper },
): Promise<{ event: CaseEvent; stampedAt?: Date; stampFailed?: true }> {
  const state = await readCase(dir);
  return append(dir, state, await transferInput({ caseId: state.info.caseId, lines: state.lines, events: state.events }, action, options), options.now ?? new Date(), options.stamp);
}

/**
 * What: Builds the fields of a hand-over, receipt or role change from a
 *   case log that was already read and checked.
 * Why: Plain cases and encrypted cases (whose log is opened with the key
 *   first) must record these events by exactly the same rules.
 * Security/quality: A receipt names the open hand-over it answers (the
 *   only open one unless a number is given), taken from the checked log,
 *   never from outside; the core checks the rest when the line is built.
 */
export async function transferInput(
  log: { readonly caseId: string; readonly lines: readonly string[]; readonly events: readonly CaseEvent[] },
  action: 'handed-over' | 'received' | 'role-assigned' | 'role-revoked',
  options: { actor?: string; performerRole?: PerformerRole; note?: string; target?: string; location?: string; answers?: number },
): Promise<CaseFields> {
  let answers: LineRef | undefined;
  if (action === 'received') {
    const open = (await checkCaseLog(log.lines.join('\n'), log.caseId)).openHandovers ?? [];
    const seq = options.answers ?? (open.length === 1 ? open[0] : undefined);
    if (seq === undefined) throw new CaseError(open.length === 0 ? 'no-handover' : 'which-handover', open.join(', '));
    const event = log.events.find((e) => e.seq === seq);
    if (event === undefined || !open.includes(seq)) throw new CaseError('no-handover', String(seq));
    answers = { seq, sha256: event.sha256 };
  }
  return {
    action,
    ...who(options),
    ...(options.note === undefined ? {} : { note: options.note }),
    ...(options.target === undefined ? {} : { target: options.target }),
    ...(options.location === undefined ? {} : { location: options.location }),
    ...(answers === undefined ? {} : { answers }),
  };
}

/**
 * What: Records that a capture leaves the case, or adds a note.
 * Why: Removal must be visible and explained, never silent.
 * Security/quality: Deletes nothing; the check then expects the folder to
 *   be gone and says so while it is still there.
 */
export async function removeOrNote(dir: string, action: 'removed' | 'note', options: { which?: string; actor?: string; performerRole?: PerformerRole; note?: string; now?: Date; stamp?: LineStamper }): Promise<{ event: CaseEvent; stampedAt?: Date; stampFailed?: true }> {
  const state = await readCase(dir);
  let member: CaseMember | undefined;
  if (action === 'removed') {
    member = state.members.find((m) => m.captureId === options.which || m.folder === options.which);
    if (member === undefined) throw new CaseError('not-found', options.which ?? '');
  }
  return append(dir, state, { action, ...(member === undefined ? {} : { member }), ...who(options), ...(options.note === undefined ? {} : { note: options.note }) }, options.now ?? new Date(), options.stamp);
}

/**
 * A place where a stopped run left a step begun:
 *   - "log": the case log; line "seq" is already saved.
 *   - "custody": the chain of a capture in the case; line "seq" is saved.
 *   - "capture": a capture that is not in the log: taking it in was cut
 *     short, or the log is older than the capture. "complete" is set if all
 *     its files are in the storage unchanged; "stored" is then its folder
 *     there, unless two files share one stored copy. "empty" is the topmost
 *     folder that holds nothing but the empty place made for it.
 */
export type BegunPart =
  | { readonly part: 'log'; readonly seq?: number; readonly action?: string }
  | { readonly part: 'custody'; readonly captureId: string; readonly seq?: number; readonly action?: string }
  | { readonly part: 'capture'; readonly captureId: string; readonly complete?: true; readonly stored?: string; readonly empty?: string };

/** Details of the "broken" error for a case without any event; the words shown for them say what to do. */
export const LOG_MISSING = 'the case log is missing or empty';
/** The same if a signing key file lies there that case.json does not name. */
export const LOG_MISSING_KEY = `${LOG_MISSING}; ${KEY_WITHOUT_EVENT}`;

/**
 * What: The error that refuses a step on a case without any event.
 * Why: Every case has at least "opened". What is missing may have been
 *   deleted, so the user is sent to a backup first.
 * Security/quality: Says the same as the check. That making the case was cut
 *   short is named as one possible cause only, never as the cause.
 */
export function logMissingError(dir: string, caseJson: Uint8Array): CaseError {
  return new CaseError('broken', plainSigningOf(caseJson) === undefined && hasKeyFile(dir) ? LOG_MISSING_KEY : LOG_MISSING);
}

/** A step a stopped run left begun that the running command has finished. */
export type FinishedStep = { readonly part: 'log' | 'custody' | 'capture'; readonly captureId?: string; readonly seq?: number; readonly action?: string };

/** Result of checking a case. */
export interface CaseCheck {
  readonly ok: boolean;
  readonly caseId?: string;
  readonly events: number;
  readonly members: number;
  readonly root?: string;
  readonly problem?: string;
  /** The storage folder of a case stored in OCFL, if it is gone. */
  readonly storageMissing?: string;
  /** Members whose folder is missing (removed without an event). */
  readonly missing: readonly string[];
  /** Capture folders in the case that the log does not list. */
  readonly unlisted: readonly string[];
  /** Members whose manifest changed since they were added. */
  readonly changed: readonly string[];
  /** Members whose own folder check failed. */
  readonly invalid: readonly string[];
  readonly stamps: { readonly valid: number; readonly invalid: number; readonly last?: Date; readonly extraInvalid?: number; /** Further or later stamps of chain lines that do not fit their line. */ readonly chainInvalid?: number };
  /** Members whose chain no longer holds the line the case log names. */
  readonly custodyMismatch?: readonly string[];
  /** Case-wide hand-overs without a receipt. */
  readonly openHandovers?: readonly number[];
  /** Events that do not fit the roles assigned in the case (remarks only). */
  readonly roleHints?: readonly RoleHint[];
  /** Device signatures against the device register, if any device is involved. */
  readonly devices?: CaseDeviceReport;
  /**
   * Storage root findings (OCFL): all problems (English, for JSON), and
   * among them files this tool would not have written (strange) and files
   * for lines that do not exist (orphans), named for localised output.
   */
  readonly storage?: { readonly objects: number; readonly problems: readonly string[]; readonly strange?: readonly string[]; readonly orphans?: readonly string[] };
  /** Set when a stopped run left a step begun: the next command that writes finishes it. */
  readonly begunStep?: true;
  /** Set when the case log has no event: every case has at least "opened". */
  readonly logMissing?: true;
  /** Where, and what is already saved. */
  readonly begunIn?: readonly BegunPart[];
  /** Steps that are only partly saved, or were changed since (with their path): they can never be finished. */
  readonly damagedStep?: readonly string[];
  /** Entries that should be real files or folders of the case, but are links or special files (full paths). */
  readonly notReal?: readonly string[];
  /** Files and folders of the storage that could not be read. */
  readonly unreadable?: readonly string[];
  /** Folders of captures that were not compared with the log, because a file of theirs could not be read. */
  readonly partlyChecked?: readonly string[];
  /** Folders of objects that hold newer versions than their root inventory names (an unfinished sync or copy). */
  readonly newerSteps?: readonly string[];
  /** Identifiers of captures the log took in whose place in the storage holds no version any more. */
  readonly filesLost?: readonly string[];
  /** Set when the log cannot be read, so nothing else of the case was checked. */
  readonly restUnchecked?: true;
  /** Set when the case carries the ".incomplete" marker (not written completely). */
  readonly incomplete?: true;
  /** Signing key and statements of the case, if it has a key (or problems). */
  readonly signatures?: PlainSignatureCheck;
  /** What shows, without its passphrase, to be wrong with the signing key file (a warning: the case itself is unchanged). Without a signing key only "no-folder" is named. */
  readonly signingKeyFile?: SigningKeyFileState;
  /** Set if the folder of the signing key is a link to a real folder (a note: signing still works while that folder can be reached). */
  readonly signingKeyFolderLinked?: true;
  /** Shares of a case key in the case folder, or places not searched for them (a warning). */
  readonly keyShares?: ShareSearch;
  /** Set when a fingerprint was given and the case's does not match. */
  readonly fingerprintMismatch?: { readonly expected: string; readonly found: string };
}

/**
 * What: Searches a case folder for shares of a case key; nothing if there is
 *   nothing to say.
 * Why: Both layouts report them the same way.
 * Security/quality: A warning, never an error: the evidence is unchanged.
 *   Places that could not be searched are reported, too.
 */
export async function sharesToReport(dir: string): Promise<ShareSearch | undefined> {
  const search = await findKeyShares(dir);
  return foundNoShares(search) && search.unsearched.length === 0 ? undefined : search;
}

/**
 * What: The same search for a case that cannot be read, as a field of its
 *   check.
 * Why: Shares open another case, whatever is wrong with this one.
 * Security/quality: Only if case.json is there as an ordinary file: a folder
 *   named by mistake is never searched.
 */
export async function sharesOfUnread(dir: string): Promise<Pick<CaseCheck, 'keyShares'>> {
  if (!((await lstat(join(dir, CASE_FILE)).catch(() => undefined))?.isFile() ?? false)) return {};
  const keyShares = await sharesToReport(dir);
  return keyShares === undefined ? {} : { keyShares };
}

/**
 * What: What a check says of the signing key file; nothing if all is well.
 * Why: Both layouts ask the same.
 * Security/quality: In a case without a signing key only something in the
 *   way of the key folder is named; a missing file is right there. A link to
 *   a real folder is in the way there, too, as no key is ever put through one;
 *   a key that is behind one already can still be used.
 */
export async function keyFileToReport(dir: string, caseId: string, caseJson: Uint8Array): Promise<Pick<CaseCheck, 'signingKeyFile' | 'signingKeyFolderLinked'>> {
  const signed = plainSigningOf(caseJson) !== undefined;
  const linked = signed && (await keyFolderLinked(dir));
  const state = linked ? await keyFileShape(dir, caseId) : signed ? await signingKeyFileState(dir, caseId) : (await keyFolderBlocked(dir)) ? 'no-folder' : undefined;
  return { ...(state === undefined ? {} : { signingKeyFile: state }), ...(linked ? { signingKeyFolderLinked: true as const } : {}) };
}

/**
 * What: Checks a whole case: log, stamps, folders and every capture.
 * Why: One command answers "is this case complete and unchanged?".
 * Security/quality: The member list comes from the log only; folders are
 *   compared with it in both directions; every member gets the full folder
 *   check; each stamp must cover its exact line and times must not go back.
 */
export async function checkCase(dir: string, lists?: TrustedLists, expectedFingerprint?: string): Promise<CaseCheck> {
  const empty = { events: 0, members: 0, missing: [], unlisted: [], changed: [], invalid: [], stamps: { valid: 0, invalid: 0 } };
  const found = await notRealEntries(dir);
  const notReal = found.length === 0 ? {} : { notReal: found };
  // Without case.json or the log itself nothing else can be judged.
  if (lies(found, join(dir, CASE_FILE)) || lies(found, join(dir, CASE_LOG_FILE))) return { ...empty, ok: false, ...notReal, restUnchecked: true, ...(await sharesOfUnread(dir)) };
  let state: Awaited<ReturnType<typeof readCase>>;
  try {
    state = await readCase(dir, { emptyLog: true, evenNotReal: true });
  } catch (error) {
    return { ...empty, ok: false, ...notReal, problem: error instanceof CaseError ? `${error.reason}: ${error.message}` : (error as Error).message, ...(error instanceof CaseError && error.reason === 'not-a-case' ? {} : { restUnchecked: true as const }), ...(await sharesOfUnread(dir)) };
  }
  const names = await readdir(dir);
  const folders = names.filter(isBundleFolderName);
  const memberFolders = new Set(state.members.map((m) => m.folder));
  const missing = state.members.filter((m) => !folders.includes(m.folder)).map((m) => m.folder);
  const unlisted = folders.filter((f) => !memberFolders.has(f));
  const changed: string[] = [];
  const invalid: string[] = [];
  const signed: Array<SignedLine & { readonly where: string; readonly publicKey?: string }> = [];
  const logStampAt = new Map<number, Date>();
  const deviceProblems: string[] = [];
  let chainInvalid = 0;
  // What lies partly behind a link is named as that only: nobody can say
  // whether the case holds it whole.
  const partlyChecked = state.members.map((m) => m.folder).filter((f) => [f, custodyFileName(f), custodyStampFolder(f), `${f}_private.json`].some((name) => touches(found, join(dir, name))));
  for (const m of state.members) {
    if (missing.includes(m.folder) || partlyChecked.includes(m.folder)) continue;
    const now = await memberOf(join(dir, m.folder)).catch(() => undefined);
    if (now === undefined || now.captureId !== m.captureId || now.manifestSha256 !== m.manifestSha256) {
      changed.push(m.folder);
      continue;
    }
    const folderCheck = await checkFolder({ label: join(dir, m.folder), source: await openCapture(join(dir, m.folder), true) }, undefined, lists);
    if (!folderCheck.ok) invalid.push(m.folder);
    // Further and later stamps of chain lines that do not fit their line,
    // counted as in a case stored in OCFL (encrypting writes the number
    // into the seal, so it must be known in this layout too).
    chainInvalid += (folderCheck.custody?.extraInvalid ?? 0) + (folderCheck.custody?.lateInvalid ?? 0);
    for (const l of folderCheck.custody?.signedLines ?? []) signed.push({ ...l, where: m.folder });
  }
  const unreadable: string[] = [];
  // Only "not there" may stay unsaid. All else is a finding, even if nobody
  // else saw it; a locked folder is named once, not each file in it. If a
  // file or a link lies in the place of the folder, Windows calls the files
  // in it "not there", too; so the folder itself is looked at first.
  const unread = async (path: string, error: unknown): Promise<void> => {
    if (lies(found, path) || lies(unreadable, path)) return;
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      const folder = dirname(path);
      try {
        if (!(await lstat(folder)).isDirectory()) found.push(folder);
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== 'ENOENT') unreadable.push(folder);
      }
    } else if (error instanceof UnreadableError) unreadable.push(path);
    else (isReadFault(error) ? unreadable : found).push(await lstat(path).then(() => path, () => dirname(path)));
  };
  const stampOf = async (name: string): Promise<Uint8Array | undefined> => {
    const path = join(dir, CASE_STAMP_FOLDER, name);
    return readPlainFile(path).catch(async (error: unknown) => {
      await unread(path, error);
      return undefined;
    });
  };
  let valid = 0;
  let bad = 0;
  let extraInvalid = 0;
  let last: Date | undefined;
  const anchors = lists === undefined ? undefined : (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain);
  for (const [i, line] of state.lines.entries()) {
    const digest = createHash('sha256').update(line, 'utf8').digest();
    const tsr = await stampOf(custodyStampName(i + 1));
    let provenAt: Date | undefined;
    if (tsr !== undefined) {
      try {
        const { token } = await verifyTimeStamp(new Uint8Array(tsr), digest, undefined, anchors);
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
    if (provenAt !== undefined) logStampAt.set(i + 1, provenAt);
    const lineDevice = await lineDeviceProblem(join(dir, CASE_SIGNATURE_FOLDER), i + 1, line);
    // Something else in the place of a signature or a device record is named
    // as that, not as missing. A signature that is not valid is always named.
    const device = state.events[i]?.device;
    const missing = lineDevice.why === 'missing' ? lineSignatureName(i + 1) : lineDevice.why === 'unknown-device' && device !== undefined && isDeviceId(device) ? deviceRecordName(device) : undefined;
    const notRealThere = missing !== undefined && lies(found, join(dir, CASE_SIGNATURE_FOLDER, missing));
    if (lineDevice.problem !== undefined && !notRealThere) deviceProblems.push(`case log ${lineDevice.problem}`);
    else if (lineDevice.record !== undefined) signed.push({ seq: i + 1, deviceId: lineDevice.record.deviceId, fingerprint: deviceFingerprint(lineDevice.record), publicKey: lineDevice.record.publicKey, ...(provenAt === undefined ? {} : { provenAt }), where: 'case log' });
    // Further stamps from other authorities: each must fit the line; a bad
    // one is reported, the main stamp still decides the order.
    for (let n = 2; n <= MAX_EVENT_STAMPS; n += 1) {
      const more = await stampOf(custodyStampName(i + 1, n));
      if (more === undefined) continue;
      await verifyTimeStamp(new Uint8Array(more), digest, undefined, anchors).catch(() => {
        extraInvalid += 1;
      });
    }
  }
  // Every chain head named in the log must still be in that chain, with
  // the same hash: a chain cut back or rewritten after it was anchored shows.
  const custodyMismatch = new Set<string>();
  const chains: { captureId: string; events: readonly CustodyEvent[] }[] = [];
  for (const m of state.members) {
    if (partlyChecked.includes(m.folder)) continue;
    const text = await readPlainText(join(dir, custodyFileName(m.folder))).catch(() => undefined);
    const checked = text === undefined ? undefined : await checkCustody(text, { captureId: m.captureId });
    if (checked?.ok === true) chains.push({ captureId: m.captureId, events: checked.events });
    for (const e of state.events) {
      if (e.custodyHead === undefined || e.captureId !== m.captureId) continue;
      const named = checked?.events.find((x) => x.seq === e.custodyHead?.seq);
      if (checked?.ok !== true || named?.sha256 !== e.custodyHead.sha256) custodyMismatch.add(m.folder);
    }
  }
  const pairs = await checkCaseLog(state.lines.join('\n'), state.info.caseId);
  const hints = roleHints(state.events, chains);
  const devices = deviceReport(state.events, signed, deviceProblems, logStampAt);
  const caseJson = await readPlainFile(join(dir, CASE_FILE));
  // Each statement nobody could look at must show up as a finding, whoever
  // else looks at the folder; otherwise the case would pass unsigned.
  const unreadStatements: Array<{ readonly path: string; readonly error: unknown }> = [];
  const signatures = await checkPlainSignatures(dir, state.info.caseId, state.lines, caseJson, registerSeqs(state.events), {
    unread: (name, error) => {
      unreadStatements.push({ path: join(dir, SIGNATURES, name), error });
    },
  });
  for (const { path, error } of unreadStatements) await unread(path, error);
  const fingerprintProblem = expectedFingerprint !== undefined && signatures.fingerprint !== normaliseFingerprint(expectedFingerprint);
  const keyShares = await sharesToReport(dir);
  const lastEvent = state.events[state.events.length - 1];
  const logMissing = state.lines.length === 0;
  const ok = found.length === 0 && unreadable.length === 0 && !logMissing && missing.length === 0 && unlisted.length === 0 && changed.length === 0 && invalid.length === 0 && bad === 0 && custodyMismatch.size === 0 && devices.problems.length === 0 && signatures.problems.length === 0 && !fingerprintProblem;
  return {
    ok,
    caseId: state.info.caseId,
    events: state.events.length,
    members: state.members.length,
    ...(lastEvent === undefined ? {} : { root: lastEvent.root }),
    ...(found.length === 0 ? {} : { notReal: found }),
    ...(unreadable.length === 0 ? {} : { unreadable }),
    ...(partlyChecked.length === 0 ? {} : { partlyChecked }),
    missing,
    unlisted,
    changed,
    invalid,
    stamps: { valid, invalid: bad, ...(last === undefined ? {} : { last }), ...(extraInvalid === 0 ? {} : { extraInvalid }), ...(chainInvalid === 0 ? {} : { chainInvalid }) },
    ...(custodyMismatch.size === 0 ? {} : { custodyMismatch: [...custodyMismatch] }),
    ...((pairs.openHandovers ?? []).length === 0 ? {} : { openHandovers: pairs.openHandovers }),
    ...(hints.length === 0 ? {} : { roleHints: hints }),
    ...(devices.signedLines === 0 && devices.registered === 0 && devices.problems.length === 0 ? {} : { devices }),
    ...(signatures.fingerprint === undefined && signatures.problems.length === 0 && signatures.unconfirmedRegister === undefined ? {} : { signatures }),
    ...(logMissing ? { logMissing } : {}),
    ...(await keyFileToReport(dir, state.info.caseId, caseJson)),
    ...(keyShares === undefined ? {} : { keyShares }),
    ...(fingerprintProblem ? { fingerprintMismatch: { expected: normaliseFingerprint(expectedFingerprint ?? ''), found: signatures.fingerprint ?? '' } } : {}),
  };
}

/**
 * What: Tells whether a failed case check failed only because of device
 *   findings.
 * Why: Opening, encrypting and rekeying must go on in that case: anyone
 *   with write access could add a line signed by a revoked device, and
 *   would otherwise lock the key holders out of their evidence.
 * Security/quality: Every other finding still counts; the device findings
 *   stay in the check of the result.
 */
export function onlyDeviceFindings(check: CaseCheck): boolean {
  return (
    check.problem === undefined && (check.storage?.problems ?? []).length === 0 && check.missing.length === 0 && check.unlisted.length === 0 && check.changed.length === 0 && check.invalid.length === 0 && check.stamps.invalid === 0 &&
    (check.custodyMismatch ?? []).length === 0 && (check.signatures?.problems ?? []).length === 0 && check.fingerprintMismatch === undefined && (check.devices?.problems ?? []).length > 0
  );
}

/** What the device check of a case found. */
export interface CaseDeviceReport {
  /** Devices in the register, and how many of them are revoked. */
  readonly registered: number;
  readonly revoked: number;
  /** Lines (case log and chains) with a valid device signature. */
  readonly signedLines: number;
  /** Devices that signed lines but are not in the register (hint). */
  readonly unregistered: ReadonlyArray<{ readonly deviceId: string; readonly fingerprint: string }>;
  /** Signed lines that do not count (revoked device, other key). */
  readonly problems: readonly string[];
  /**
   * Case-log events whose device signature was checked and counts, so a
   * report may say "signed by" only for these (the line's own device field
   * is just a statement).
   */
  readonly verifiedLogLines: readonly number[];
}

/**
 * What: Holds every device-signed line of a case against the register.
 * Why: A revoked device's lines count only if they came before the
 *   revocation: in the case log by their place before the revocation line,
 *   in chains by a valid time-stamp before the revocation's own stamp (or
 *   its stated time); a line whose key is not the one the register holds
 *   for that device does not count at all.
 * Security/quality: The register comes from the checked case log only.
 *   Unregistered devices are a hint, not an error, because a device may be
 *   registered after its first captures.
 */
export function deviceReport(events: readonly CaseEvent[], signed: ReadonlyArray<SignedLine & { readonly where: string; readonly publicKey?: string }>, problems: readonly string[], logStampAt: ReadonlyMap<number, Date>): CaseDeviceReport {
  const register = deviceRegister(events).devices;
  const out = [...problems];
  const unregistered = new Map<string, string>();
  const revocationOf = new Map(events.filter((e) => e.action === 'device-revoked').map((e) => [e.seq, e.revokedDevice]));
  const verified: number[] = [];
  for (const line of signed) {
    const before = out.length;
    look(line);
    if (line.where === 'case log' && out.length === before) verified.push(line.seq);
  }
  function look(line: (typeof signed)[number]): void {
    const device = register.get(line.deviceId);
    // A device may sign its own revocation (the key holders' signature is
    // what makes that line count).
    if (line.where === 'case log' && revocationOf.get(line.seq) === line.deviceId) return;
    if (device !== undefined && line.fingerprint !== deviceFingerprint(device)) {
      out.push(`${line.where} event ${line.seq}: signed with a key other than the registered one`);
      return;
    }
    // In the case log, order decides: a line before the key holders'
    // revocation line came first (hash chain). Chains are held against the
    // revocation's time-stamp, or its stated time if it has none.
    if (line.where === 'case log' && device?.revoked !== undefined && line.seq < device.revoked.seq) return;
    if (line.where === 'case log' && device?.revoked !== undefined && line.seq > device.revoked.seq) {
      out.push(`${line.where} event ${line.seq}: signed by a revoked device after its revocation`);
      return;
    }
    const cutoff = device?.revoked === undefined ? undefined : logStampAt.get(device.revoked.seq)?.toISOString();
    const standing = deviceStanding(device, line.provenAt?.toISOString(), cutoff);
    if (standing === 'unregistered') unregistered.set(line.deviceId, line.fingerprint);
    else if (standing === 'after-revocation') out.push(`${line.where} event ${line.seq}: signed by a revoked device after its revocation`);
    else if (standing === 'unproven') out.push(`${line.where} event ${line.seq}: signed by a revoked device, and no time-stamp shows it was before the revocation`);
  }
  const all = [...register.values()];
  return { registered: all.length, revoked: all.filter((d) => d.revoked !== undefined).length, signedLines: signed.length, unregistered: [...unregistered].map(([deviceId, fingerprint]) => ({ deviceId, fingerprint })), problems: out, verifiedLogLines: verified };
}

/**
 * What: Builds the inclusion proof of one capture (by identifier or folder
 *   name) at the last event or at event `seq`.
 * Why: To hand over one capture with a proof that it belonged to the case.
 * Security/quality: Includes the event's own time-stamp, if there is one.
 */
export async function proveInCase(dir: string, which: string, seq?: number): Promise<CaseProof> {
  const state = await readCase(dir);
  const everyMember = new Map<string, string>();
  for (const e of state.events) if (e.captureId !== undefined && e.folder !== undefined) everyMember.set(e.folder, e.captureId);
  const captureId = everyMember.get(which) ?? which;
  const at = seq ?? state.events.length;
  const tsr = await readPlainFile(join(dir, CASE_STAMP_FOLDER, `${at}.tsr`)).catch(() => undefined);
  return buildCaseProof(state.lines.join('\n'), captureId, at, tsr === undefined ? undefined : new Uint8Array(tsr));
}

/**
 * What: Checks a proof file, optionally against the capture folder.
 * Why: The receiver checks without the rest of the case.
 * Security/quality: Path, event hash and root (core); the event's stamp;
 *   and, with a folder, that its manifest has the hash named in the proof.
 *   The user's own copy of a capture may hold links. A capture in a case of
 *   the older folder layout, named by its place there, is refused if anything
 *   of that case lies behind one. In the current storage it is not looked for;
 *   the hash of the manifest is compared all the same.
 */
export async function checkProof(proof: CaseProof, capture?: string, lists?: TrustedLists): Promise<{ ok: boolean; problem?: CaseProofProblem; detail?: string; stampedAt?: Date; manifest?: 'matches' | 'differs' }> {
  const core = await verifyCaseProof(proof);
  if (!core.ok) return core.problem === undefined ? { ok: false } : { ok: false, problem: core.problem };
  let stampedAt: Date | undefined;
  if (proof.timestamp !== undefined) {
    try {
      const anchors = lists === undefined ? undefined : (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain);
      stampedAt = (await verifyTimeStamp(new Uint8Array(Buffer.from(proof.timestamp, 'base64')), createHash('sha256').update(proof.event, 'utf8').digest(), undefined, anchors)).token.genTime;
    } catch (error) {
      return { ok: false, problem: 'stamp', detail: (error as Error).message };
    }
  }
  let manifest: 'matches' | 'differs' | undefined;
  if (capture !== undefined) {
    await refuseNotReal(dirname(resolve(capture)));
    const m = await memberOf(capture, readFollowed).catch(() => undefined);
    manifest = m !== undefined && m.captureId === proof.captureId && m.manifestSha256 === proof.manifestSha256 ? 'matches' : 'differs';
  }
  return { ok: manifest !== 'differs', ...(manifest === 'differs' ? { problem: 'folder' as const } : {}), ...(stampedAt === undefined ? {} : { stampedAt }), ...(manifest === undefined ? {} : { manifest }) };
}
