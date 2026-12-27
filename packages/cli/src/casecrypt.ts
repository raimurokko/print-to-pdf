/**
 * What: Encrypted case files: turn a plain case into an encrypted one, check
 *   an encrypted case without any key, and open it again with a key, a
 *   passphrase or k of n key shares. Also makes new post-quantum keys.
 * Why: The levels "elevated" and "high-risk" call for cases that reveal
 *   nothing when a device is seized, yet stay provably complete and dated.
 *   An encrypted case keeps a public seal (only random identifiers, counts,
 *   Merkle roots, hashes and time-stamps) and locks everything readable
 *   (titles, addresses, folder names, notes, people, the captures).
 * Security/quality:
 *   - Format: age (age-encryption.org/v1), so every file can also be opened
 *     with the age or rage programs. Only post-quantum recipients are
 *     accepted (hybrid ML-KEM-768, "age1pq1…", and the hardware type
 *     "age1tagpq1…") or a long passphrase; older X25519 keys are refused, as
 *     the age project advises.
 *   - The case log's time-stamps cover the exact log lines; the seal lists
 *     each line's SHA-256, so the stamps can be checked without the key.
 *   - Key shares (Shamir, audited library) are bound to case, k, n and the
 *     shared recipient; they are combined only in memory, for one opening.
 *   - Secrets come only from references (keychain, Secret Service, Windows
 *     Credential Manager, environment) and are never written or printed;
 *     a new key goes into a new file with mode 0600.
 *   - Hardware tokens are used through the installed age program and its
 *     plugin, as an outside program with a fixed argument list.
 *   - This module holds the commands. Shared parts live in their own
 *     modules, so every command applies the same rules: caseformat.ts
 *     (layout and types), caseseal.ts (checking without a key and
 *     inspectCase), casekeyring.ts (resolving keys, trusting the signing
 *     key, resolveKeys), casejournal.ts (lock, seal replacement, journal).
 */

import { randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { chmod, lstat, mkdir, mkdtemp, open, readdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join, relative, resolve, sep } from 'node:path';
import { Decrypter } from 'age-encryption';
import { combine, split } from 'shamir-secret-sharing';
import { buildZip, CASE_FILE, CASE_LOG_FILE, CASE_STAMP_FOLDER, checkCaseLog, deviceRecordProblem, deviceRegister, deviceSignatureProblem, formatIsoWithOffset, isBundleFolderName, isDeviceId, localOffsetMinutes, MANIFEST_NAME, nextCaseLine, nextCaseLineAfter, parseSelectorsFile, checkCustody, custodyFileName, MAX_EVENT_STAMPS, type CaseEvent, type CaseMember, type PerformerRole, type DeviceRecord, type DeviceSignature } from '@print-to-pdf/core';
import { appendToPlainLog, CaseError, checkCase, deviceInput, onlyDeviceFindings, proofCovers, proveFolderRegister, readCase, registerProof, registerSeqs, type RegisterProof, transferInput, type CaseFields, type DeviceOptions } from './case.ts';
import { activeDevice, CASE_SIGNATURE_FOLDER, deviceRecordName, lineSignatureName, signLine, type DeviceKey } from './device.ts';
import { fileKeyOf, KeyError, lockFile, lockWithKey, makeKey, newKey, openWithKey, parseRecipient, publicFileOf, recipientId, type Envelope, type OpeningKeys, type PublicRecipient } from './casekeys.ts';
import { type BesideFiles, MOVE_PREFIX, placeCase, type PlaceOptions, refuseIncomplete } from './caseplace.ts';
import { liesIn, placeOf } from './caseinside.ts';
import { removeOnSignal, removePlain } from './cleanup.ts';
import { continuesPin, fingerprintOf, newSigningKey, pinAt, recipientHashes, sameSnapshot, sealSigningTrace, SIGNATURES, signStatement, type SignedStatement, SIGNING_ALG, stampHashes, statementHashes, statementOf, statementText, takeSnapshot, type Pin, type SigningInfo, type SigningSecret, type Snapshot } from './casesign.ts';
import type { TrustedLists } from './trustedlist.ts';
import { openZip } from './zip.ts';
import { CASEKEY_PASS, CASE_RECIPIENT, type CaseKeyShare, type CaseKeys, type ConfirmedCapture, CryptError, type EncryptOptions, FORMAT_V2, INFO_AGE, ITEMS, KEYS, KEY_FOLDERS, LOG_AGE, LOG_DIR, LOG_SIGNATURES_AGE, MIN_PASSPHRASE, OWN_KEY_SCHEMA, PASS_AGE, RECIPIENTS, SEAL_FILE, SEAL_STAMPS, SELECTORS_AGE, SELECTORS_PLAIN, SHARES, SIGNING_AGE, type SealLine, envelopeName, isKeyFile, nonce, sealLine, sha, linesOf } from './caseformat.ts';
import { commitStaged, finishInterrupted, preparedStep, replaceSeal, signedStep, withCaseLock } from './casejournal.ts';
import { ageProgram, downgradeError, ownKeyOf, resolveKeys, sharedIdentity, trustedSigning } from './casekeyring.ts';
import { checkSeal, inspectCase, leftovers, unlistedFiles, type CaseInfo, type Inspected } from './caseseal.ts';

// The public interface stays here; parts live in their own modules.
export { type CaseKeys, type ConfirmedCapture, CryptError, type EncryptOptions, FORMAT_V2, MIN_PASSPHRASE, SEAL_FILE, SEAL_STAMPS, type SealLine, recipientKind } from './caseformat.ts';
export { finishInterrupted } from './casejournal.ts';
export { type SealCheck, checkSeal, hasEncryptedFiles, isEncryptedCase } from './caseseal.ts';

/**
 * What: Checks that a selector list belongs to the given case.
 * Why: The list is taken into the encrypted case and restored on opening;
 *   a list of another case, or a file that is not a list at all, must not
 *   travel along unnoticed.
 * Security/quality: The same full check as the search uses (format name,
 *   case identifier, every entry and value), so nothing the search would
 *   refuse is carried in or out.
 */
function isSelectorListOf(data: Uint8Array, caseId: string): boolean {
  try {
    parseSelectorsFile(new TextDecoder().decode(data), caseId);
    return true;
  } catch {
    return false;
  }
}

/** Files of a folder, recursively, as ZIP entries (relative names). */
async function folderEntries(root: string, base: string): Promise<Array<{ name: string; data: Uint8Array; deflate: boolean }>> {
  const out: Array<{ name: string; data: Uint8Array; deflate: boolean }> = [];
  const walk = async (dir: string): Promise<void> => {
    for (const name of (await readdir(dir)).sort()) {
      const full = join(dir, name);
      if ((await stat(full)).isDirectory()) await walk(full);
      else out.push({ name: relative(base, full).split(sep).join('/'), data: new Uint8Array(await readFile(full)), deflate: true });
    }
  };
  await walk(root);
  return out;
}

/** Names a case's device signature folder may hold: line signatures and device records. */
const SIGNATURE_FILE = /^(?:[1-9][0-9]{0,8}\.dsig|device-[0-9a-f-]{36}\.json)$/u;

/**
 * What: Tells whether a name is one the device signature folder may hold
 *   ("<seq>.dsig" or "device-<id>.json" with a real device identifier).
 * Why: Only these files are carried into and out of an encrypted case;
 *   anything else (system files, planted names) stays behind.
 * Security/quality: Plain names only, no separators or "..".
 */
function isSignatureFileName(name: string): boolean {
  if (!SIGNATURE_FILE.test(name)) return false;
  return !name.startsWith('device-') || isDeviceId(name.slice('device-'.length, -'.json'.length));
}

/**
 * What: Reads the device signatures of a plain case's log lines as ZIP
 *   entries (flat names).
 * Why: They show which device wrote each line; encrypting a case must
 *   keep them, and keep them locked like the log they describe.
 * Security/quality: Only plain files with signature names are taken (no
 *   links, no folders, no other names), and only signatures of lines that
 *   exist and name a device, and records of devices that lines name:
 *   leftovers of a stopped run stay behind, so they cannot meet a later
 *   line of the same number. Their form is checked again when the opened
 *   case is checked.
 */
async function signatureEntries(plain: string, lines: readonly string[]): Promise<Array<{ name: string; data: Uint8Array; deflate: boolean }>> {
  const folder = join(plain, CASE_SIGNATURE_FOLDER);
  const deviceOf = lines.map((l) => {
    try {
      const d = (JSON.parse(l) as { device?: unknown }).device;
      return typeof d === 'string' ? d : undefined;
    } catch {
      return undefined;
    }
  });
  const named = new Set(deviceOf.filter((d): d is string => d !== undefined));
  const out: Array<{ name: string; data: Uint8Array; deflate: boolean }> = [];
  for (const name of (await readdir(folder).catch(() => [] as string[])).sort()) {
    if (!isSignatureFileName(name)) continue;
    if (name.startsWith('device-')) {
      if (!named.has(name.slice('device-'.length, -'.json'.length))) continue;
    } else {
      const n = Number(name.slice(0, -'.dsig'.length));
      if (!Number.isInteger(n) || n < 1 || deviceOf[n - 1] === undefined) continue;
    }
    const info = await lstat(join(folder, name));
    if (!info.isFile()) continue;
    out.push({ name, data: new Uint8Array(await readFile(join(folder, name))), deflate: true });
  }
  return out;
}

/**
 * What: Splits the plain text of a later log file into its line and, if
 *   present, the device signature and record.
 * Why: Reading must accept exactly what logFileText writes, nothing more.
 * Security/quality: The text must end with one line break and hold one or
 *   three non-empty lines; anything else (blank lines, extra parts) stops
 *   the reading. Files of older versions hold one line and stay valid.
 */
function logFileParts(text: string, name: string): [string] | [string, string, string] {
  const parts = text.endsWith('\n') ? text.slice(0, -1).split('\n') : [];
  if ((parts.length !== 1 && parts.length !== 3) || parts.some((p) => p === '' || p.trim() !== p)) throw new CryptError('broken', `${name}: not one log line`);
  return parts as [string] | [string, string, string];
}

/**
 * What: The plain text of one later log file of an encrypted case: the
 *   case log line, and, when a device wrote it, the device signature and
 *   the device record, one per line.
 * Why: An encrypted case must not show which device worked on it, and
 *   the unsigned tail after a key holder's signature may only add the
 *   capture's own files. Keeping the signature inside the log file adds
 *   no file and keeps it as locked as the line itself.
 * Security/quality: The first line is the exact case log line (its hash is
 *   in the seal); the signature is made over exactly that line (about 2.5
 *   seconds with SLH-DSA-128s). Files with a single line stay valid.
 */
function logFileText(line: string, key: DeviceKey | undefined): string {
  if (key === undefined) return `${line}\n`;
  return `${line}\n${JSON.stringify(signLine(key, line))}\n${JSON.stringify(key.record)}\n`;
}

/**
 * What: The case's public recipients, read from the snapshot the caller
 *   checked, each checked against the name case.json gives it.
 * Why: Captures added without a key and key-holder events are both
 *   encrypted to exactly these recipients, which the signature covers.
 * Security/quality: A file that does not hold the key its name promises
 *   is refused; no recipient comes from anywhere but the checked bytes.
 */
function publicRecipients(snapshot: Snapshot, info: CaseInfo): PublicRecipient[] {
  const recipients: PublicRecipient[] = [];
  for (const r of info.encrypted?.recipients ?? []) {
    const bytes = snapshot.recipients.get(`${RECIPIENTS}/${r.id ?? ''}.pub`);
    if (bytes === undefined) throw new CryptError('broken', `${RECIPIENTS}/${r.id ?? ''}.pub`);
    const parsed = parseRecipient(new TextDecoder().decode(bytes));
    // The file must hold the key its name promises.
    if (recipientId(parsed) !== r.id) throw new CryptError('broken', `${RECIPIENTS}/${r.id ?? ''}.pub does not match its name`);
    recipients.push(parsed);
  }
  return recipients;
}

/**
 * What: Writes an encrypted copy of a plain case into a new folder
 *   (format 2: data only symmetric, key envelopes per file).
 * Why: First step from a working case to one that can travel or be stored.
 * Security/quality:
 *   - The plain case must pass the full case check first.
 *   - A random 256-bit case key exists when a passphrase or shares are
 *     chosen; it is never written in plain form. Variant B allows neither
 *     personal recipients nor a passphrase: only k shares open the case.
 *   - Each file gets its own file key; envelopes hold it for the case key
 *     and each personal recipient ("pq+mce" needs both kinds to open). The
 *     case's own recipient is kept only for captures added later without a
 *     key, never in these envelopes, so a passphrase or shares case stays
 *     purely symmetric.
 *   - Plain share files are written new with mode 0600 into the folder the
 *     user named; nothing is overwritten. The plain case stays as it is.
 *   - Device register lines need the confirmation of their source: "proof"
 *     is for the private copy of a stored case, which leaves the signing
 *     key out; any other case is asked itself (see encryptChecked).
 *   - "plain" is read more than once, so it must be a folder nobody else
 *     writes to: the command line passes a private copy (see casecopy.ts).
 *   - The case appears in the target in one moment, whole and checked, or
 *     not at all (see placeCase); plain shares lie in their folder before
 *     that and go again if it does not appear.
 */
export async function encryptCase(plain: string, target: string, options: EncryptOptions, lists?: TrustedLists, env: NodeJS.ProcessEnv = process.env, proof?: RegisterProof, placing: EncryptPlacing = {}): Promise<EncryptResult> {
  return encryptChecked(plain, target, options, lists, env, proof, placing, async (built, place) => {
    await place(built.beside);
    placing.onPlaced?.(placedOf(built.result));
    await placing.pause?.('place-done');
    return built.result;
  });
}

/** What the user must know about a new case even if the run is stopped right after it appeared. */
export interface PlacedCase {
  readonly fingerprint: string;
  /** Files with key shares in plain form (paths only, never a share). */
  readonly plainShares: readonly string[];
}

/** What of a finished case goes to the user on a stop signal (see EncryptPlacing). */
function placedOf(result: EncryptResult): PlacedCase {
  return { fingerprint: result.fingerprint, plainShares: result.plainShares ?? [] };
}

/** How an encrypted case is placed (see PlaceOptions). */
export interface EncryptPlacing extends PlaceOptions {
  /**
   * Called the moment the new case is in place, before the run waits again,
   * so a stop signal from then on finds it told. For "case rekey" the
   * second argument tells (synchronously) how the original stands by then.
   */
  readonly onPlaced?: (made: PlacedCase, original?: () => OriginalAfter) => void;
  /**
   * Told when the private folder with the plain case cannot be removed; the
   * result then still comes (see removePlain). "stopped": on a stop signal;
   * it must then write synchronously.
   */
  readonly onPlainLeft?: (folder: string, error: unknown, stopped?: boolean) => void;
}

/** How the original of a rekeyed case stands once the new case is in place. */
export interface OriginalAfter {
  /** Whether the line that points to the new case is in its seal. */
  readonly noted: boolean;
  /** Whether it was compared once more since the new case appeared. */
  readonly compared: boolean;
  /** What is new or changed in it, if anything. */
  readonly changed?: string;
  /** Its fingerprint as checked at the start, if it is signed. */
  readonly fingerprint?: string;
}

/** A finished encrypted case in its working folder, and the shares that go beside it. */
interface BuiltCase {
  readonly result: EncryptResult;
  readonly beside?: BesideFiles;
}

/**
 * What: Checks what the user chose for encrypting: the passphrase, the
 *   numbers of shares, and that there is a way to open the case.
 * Why: Said before anything is made, by every command that encrypts.
 * Security/quality: Pure. Variant B allows neither personal keys nor a
 *   passphrase, so only the shares open the case.
 */
function checkOptions(options: EncryptOptions): void {
  if (options.passphrase !== undefined && options.passphrase.length < MIN_PASSPHRASE) throw new CryptError('weak-passphrase', String(MIN_PASSPHRASE));
  const sh = options.shares;
  const n = sh === undefined ? 0 : sh.holders.length + (sh.plainCount ?? 0);
  if (sh !== undefined && (!Number.isInteger(sh.k) || sh.k < 2 || sh.k > n || n > 255 || ((sh.plainCount ?? 0) > 0 && sh.plainOut === undefined))) throw new CryptError('bad-share', `${sh.k}/${n}`);
  if (sh?.variant === 'B' ? options.recipients.length > 0 || options.passphrase !== undefined : options.recipients.length === 0 && options.passphrase === undefined && sh === undefined) {
    throw new CryptError('no-key', sh?.variant === 'B' ? 'variant B allows no personal keys' : 'no way to open');
  }
}

/**
 * What: Checks the target of an encrypted case without changing it: a new
 *   folder, or one (also through a link) with nothing but hidden entries.
 * Why: Asked before anything is written, and again when the target is
 *   claimed.
 * Security/quality: A marker of another run, or of one ended hard, refuses
 *   it as unfinished. Hidden entries stay as they are: placing never
 *   replaces anything, and taking back removes only the run's own.
 */
async function checkEncryptTarget(target: string): Promise<void> {
  if (basename(resolve(target)).startsWith(MOVE_PREFIX)) throw new CryptError('exists', target);
  if ((await lstat(target).catch(() => undefined)) === undefined) return;
  if ((await stat(target).catch(() => undefined))?.isDirectory() !== true) throw new CryptError('exists', target);
  await refuseIncomplete(target);
  if ((await readdir(target)).some((x) => !x.startsWith('.'))) throw new CryptError('exists', target);
}

/**
 * What: Refuses a folder for plain shares that is, or lies in, the new case
 *   or the case it is made from, that is no folder, or whose real place
 *   cannot be told.
 * Why: Whoever passes the case on would pass on enough shares to open it,
 *   and the check of the case does not look at such files.
 * Security/quality: Compares real places, not spellings (see liesIn). There
 *   is no option to get around it.
 */
function refuseSharesInside(target: string, options: EncryptOptions): void {
  const out = options.shares?.plainOut;
  if (out === undefined || (options.shares?.plainCount ?? 0) === 0) return;
  try {
    // A file, or a place that cannot be told, is no folder for shares.
    if (placeOf(out).missing.length === 0 && !statSync(out).isDirectory()) throw Object.assign(new Error('ENOTDIR'), { code: 'ENOTDIR' });
  } catch (error) {
    throw new CryptError('shares-folder', `${out} (${(error as NodeJS.ErrnoException).code ?? '?'})`);
  }
  for (const folder of [target, ...(options.originals ?? [])]) if (liesIn(out, folder)) throw new CryptError('shares-inside', out);
}

/**
 * What: Refuses a target that is, or lies in, the case the new one is made
 *   from.
 * Why: Whoever deletes or destroys the old case afterwards, as the tool
 *   itself advises once the new one is checked, would lose both.
 * Security/quality: Compares real places, not spellings (see liesIn). A
 *   target whose place cannot be told is refused, too. The old case may lie
 *   in the target: nothing of the new one goes with it then.
 */
function refuseTargetInside(target: string, options: EncryptOptions): void {
  for (const original of options.originals ?? []) {
    let inside: boolean;
    try {
      inside = liesIn(target, original);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code ?? '?';
      throw code === 'EINVAL' ? new CryptError('target-inside', `${target} (${code})`) : new CaseError('move-failed', `${target} (${code})`);
    }
    if (inside) throw new CryptError('target-inside', target);
  }
}

/**
 * What: Tells, before any plain text is written, whether a target can be
 *   encrypted: the choices make sense, the target is free, and something
 *   can really be sealed to every recipient and every holder of a share.
 * Why: A missing program or a damaged key must not show only after the
 *   case lies in plain text in a temporary folder.
 * Security/quality: A single zero byte is sealed and thrown away, by the
 *   very code that seals the case later, so the check cannot be more
 *   lenient than the real step.
 */
export async function checkEncryptable(target: string, options: EncryptOptions, env: NodeJS.ProcessEnv = process.env): Promise<void> {
  checkOptions(options);
  refuseTargetInside(target, options);
  refuseSharesInside(target, options);
  await checkEncryptTarget(target);
  const all = [...options.recipients, ...(options.shares?.holders ?? [])];
  if (all.length > 0) await lockFile('check', new Uint8Array(1), { recipients: all }, env);
}

/** What encrypting a case gives back. */
type EncryptResult = { caseId: string; members: number; root: string; files: number; plainShares?: readonly string[]; caseRecipientKind?: PublicRecipient['kind']; fingerprint: string; deviceFindings?: number };

/**
 * What: Does the work of encryptCase and "case rekey"; "proof" says which
 *   log lines were checked at the source of a private copy.
 * Why: Register lines (device added or revoked) are key-holder steps. The
 *   new encrypted case signs them under its own new key, so they may only
 *   go along if the case they come from confirms them: anyone who can write
 *   to the storage could have added one, or a signing key of their own.
 * Security/quality: Without a proof the case itself is asked (see
 *   proveRegister), which refuses a copy without a key. The proof is made
 *   in code from a check that passed, never from an option or the
 *   environment, and counts only for exactly the lines it was made for;
 *   a register line after them stops encrypting.
 */
async function encryptChecked<R>(plain: string, target: string, options: EncryptOptions, lists: TrustedLists | undefined, env: NodeJS.ProcessEnv, proof: RegisterProof | undefined, placing: PlaceOptions, commit: (built: BuiltCase, place: (beside?: BesideFiles) => Promise<void>) => Promise<R>): Promise<R> {
  let read: PlainRead | undefined;
  return placeCase(
    target,
    { ...placing, exact: true, checkTarget: async (t) => {
      refuseTargetInside(t, options);
      await checkEncryptTarget(t);
    } },
    async () => {
      read = await readForEncrypting(plain, options, lists, env, proof);
    },
    async (work) => {
      const built = await buildEncrypted(plain, work, read as PlainRead, options, env);
      // What is about to be placed is read back from the disk and checked
      // like any case; the seal lists every file with its hash. The trusted
      // lists go along: without them, stamps of an authority the user chose
      // would count as wrong here although the source passed with them.
      const check = await checkSeal(work, lists, built.result.fingerprint);
      if (!check.ok) throw new CryptError('broken', check.problem ?? 'the new case does not pass its check');
      return { ...built, ...(built.beside === undefined ? {} : { beside: { ...built.beside, refuse: () => refuseSharesInside(target, options) } }) };
    },
    commit,
  );
}

/** What was read and checked of a plain case before it is encrypted. */
interface PlainRead {
  readonly state: Awaited<ReturnType<typeof readCase>>;
  readonly deviceFindings: number;
  readonly chainInvalid: number;
}

/**
 * What: Reads a plain case and refuses what must not be encrypted.
 * Why: Runs before the target is touched, so a refused case leaves no trace
 *   there.
 * Security/quality: See encryptChecked for the register lines.
 */
async function readForEncrypting(plain: string, options: EncryptOptions, lists: TrustedLists | undefined, env: NodeJS.ProcessEnv, proof: RegisterProof | undefined): Promise<PlainRead> {
  checkOptions(options);
  const check = await checkCase(plain, lists);
  // Device findings stop encrypting unless the user accepts them on
  // purpose: inside the encrypted case they could only be seen with a key.
  // When accepted, their number goes into the seal, which anyone can check.
  const deviceFindings = !check.ok && onlyDeviceFindings(check) ? (check.devices?.problems.length ?? 0) : 0;
  if (!check.ok && deviceFindings === 0) throw new CryptError('broken', check.problem ?? 'case check failed');
  if (deviceFindings > 0 && options.acceptDeviceFindings !== true) throw new CryptError('device-findings', (check.devices?.problems ?? []).join('; '));
  // Stamps in chains of custody that do not fit their line do not stop
  // encrypting (the main stamps decide), but inside the encrypted case they
  // could only be seen with a key: their number goes into the seal too.
  const chainInvalid = check.stamps.chainInvalid ?? 0;
  const state = await readCase(plain);
  // Register lines go along only when their source confirms them, whatever
  // else is accepted (see above). Judged on the very lines that are locked;
  // a proof given must hold even if they name no device: register lines
  // may be what is missing.
  const register = registerSeqs(state.events);
  if (proof !== undefined || register.length > 0) {
    const confirmed = proof ?? (await proveFolderRegister(plain, state, options, env));
    if (!proofCovers(confirmed, state.info.caseId, state.lines, register)) throw new CryptError('register-unconfirmed', register.join(', '));
  }
  return { state, deviceFindings, chainInvalid };
}

/**
 * What: Writes the encrypted case into an empty working folder and gives
 *   back the shares that are to go beside it, without writing those.
 * Why: The working folder lies in the target; a share in plain form must
 *   never be there.
 * Security/quality: The files, then case.json and the signature, then the
 *   seal. Shares are put together again before they are handed on: with
 *   shares only, a wrong one would leave a case nobody can open.
 */
async function buildEncrypted(plain: string, target: string, read: PlainRead, options: EncryptOptions, env: NodeJS.ProcessEnv): Promise<BuiltCase> {
  const { state, deviceFindings, chainInvalid } = read;
  const sh = options.shares;
  const n = sh === undefined ? 0 : sh.holders.length + (sh.plainCount ?? 0);
  // The case log as it is locked: the plain log, and with key shares one
  // more key-holder line that records how many shares were made (never
  // the shares). The plain case itself stays unchanged.
  const logLines = [...state.lines];
  const logEvents = [...state.events];
  const sigEntries = await signatureEntries(plain, state.lines);
  if (sh !== undefined) {
    const key = activeDevice();
    // A device the case has revoked writes nothing more into it.
    if (key !== undefined && deviceRegister(state.events).devices.get(key.record.deviceId)?.revoked !== undefined) throw new CaseError('bad-device', `${key.record.deviceId} is revoked in this case`);
    const at = new Date();
    const next = await nextCaseLine(logLines[logLines.length - 1], state.members, {
      action: 'shares-created',
      shares: { k: sh.k, n },
      ...(key === undefined ? {} : { device: key.record.deviceId }),
      nonce: nonce(),
      at: formatIsoWithOffset(at, localOffsetMinutes(at)),
      caseId: state.info.caseId,
    });
    const event = JSON.parse(next.line) as CaseEvent;
    logLines.push(next.line);
    logEvents.push(event);
    if (key !== undefined) {
      sigEntries.push({ name: lineSignatureName(event.seq), data: new TextEncoder().encode(`${JSON.stringify(signLine(key, next.line))}\n`), deflate: true });
      const recordName = deviceRecordName(key.record.deviceId);
      if (!sigEntries.some((e) => e.name === recordName)) sigEntries.push({ name: recordName, data: new TextEncoder().encode(`${JSON.stringify(key.record, null, 2)}\n`), deflate: true });
    }
  }
  const caseKey = options.passphrase !== undefined || sh !== undefined ? newKey('ptp-ck1-') : undefined;
  const written: Record<string, Uint8Array> = {};
  // With a case key the case gets a recipient of its own: captures added
  // later without any key are also sealed to it, and whoever holds the case
  // key (passphrase, shares) opens its secret half and so every capture.
  // "pq+mce" where Classic McEliece is installed, else "pq".
  const signingKey = newSigningKey();
  let recipients = [...options.recipients];
  let caseRecipientKind: PublicRecipient['kind'] | undefined;
  if (caseKey !== undefined) {
    let own: Awaited<ReturnType<typeof makeKey>>;
    try {
      own = await makeKey('pq+mce', env);
    } catch (error) {
      if (!(error instanceof KeyError && error.reason === 'no-mceliece')) throw error;
      own = await makeKey('pq', env);
    }
    recipients = [...recipients, own.recipient];
    caseRecipientKind = own.recipient.kind;
    // The case's own key also names the signing key: it is wrapped with the
    // case key, so nobody without that key can later make the case look
    // as if it never had a signing key.
    written[CASE_RECIPIENT] = await lockWithKey(new TextEncoder().encode(JSON.stringify({ schema: OWN_KEY_SCHEMA, secret: own.secret, signingPublicKey: signingKey.publicKey })), caseKey, true);
  }
  const put = async (name: string, data: Uint8Array): Promise<void> => {
    const { cipher, envelope } = await lockFile(name, data, { ...(caseKey === undefined ? {} : { caseKey }), recipients: options.recipients }, env);
    written[name] = cipher;
    written[envelopeName(name)] = new TextEncoder().encode(`${JSON.stringify(envelope)}\n`);
  };
  // Every case gets its own signing key, encrypted like the case, so that
  // whoever opens the case can confirm its public state (see casesign.ts).
  // The encrypted key also records the recipient files and case.json it
  // was made for, so key holders later see if those were changed.
  const signing: SigningInfo = { alg: SIGNING_ALG, publicKey: signingKey.publicKey };
  const pubFiles = new Map(recipients.map((r) => [`${RECIPIENTS}/${recipientId(r)}.pub`, new TextEncoder().encode(`${JSON.stringify(publicFileOf(r))}\n`)] as const));
  const info = {
    schema: 'print-to-pdf/case',
    schemaVersion: 1,
    caseId: state.info.caseId,
    createdAt: state.info.createdAt,
    tool: state.info.tool,
    encrypted: {
      format: FORMAT_V2,
      recipients: recipients.map((r) => ({ kind: r.kind, id: recipientId(r) })),
      passphrase: options.passphrase !== undefined,
      ...(sh === undefined ? {} : { shares: { variant: sh.variant, k: sh.k, n } }),
      signing,
    },
  };
  const caseJson = new TextEncoder().encode(`${JSON.stringify(info, null, 2)}\n`);
  const publicPart = { caseJson, recipients: pubFiles, stamps: [] as const };
  const secretRecord: SigningSecret = { schema: 'print-to-pdf/case-signing-key', schemaVersion: 1, caseId: state.info.caseId, publicKey: signingKey.publicKey, secretKey: signingKey.secretKey, recipients: recipientHashes({ ...publicPart, sealText: '' }), caseJsonSha256: sha(caseJson) };
  await put(SIGNING_AGE, new TextEncoder().encode(JSON.stringify(secretRecord)));
  // The plain case's own signing key does not travel (the encrypted case
  // has its own); its public half is taken out of the locked case.json, so
  // the opened copy never names a key it does not have.
  const plainInfo = await readFile(join(plain, CASE_FILE));
  const plainJson = JSON.parse(plainInfo.toString('utf8')) as Record<string, unknown>;
  if (plainJson['signing'] === undefined) await put(INFO_AGE, new Uint8Array(plainInfo));
  else {
    delete plainJson['signing'];
    await put(INFO_AGE, new TextEncoder().encode(`${JSON.stringify(plainJson, null, 2)}\n`));
  }
  await put(LOG_AGE, new TextEncoder().encode(`${logLines.join('\n')}\n`));
  // Device signatures of the log lines travel locked, in one file.
  if (sigEntries.length > 0) await put(LOG_SIGNATURES_AGE, await buildZip(sigEntries.sort((a, b) => (a.name < b.name ? -1 : 1)), new Date(0)));
  // The selector list of the case, if there is one, is encrypted like the
  // log (and listed in the seal), so it never stays behind in plain text
  // only. A list that does not belong to this case stops the encryption.
  const selectors = await readFile(join(plain, SELECTORS_PLAIN)).catch(() => undefined);
  if (selectors !== undefined) {
    if (!isSelectorListOf(new Uint8Array(selectors), state.info.caseId)) throw new CryptError('broken', `${SELECTORS_PLAIN} does not belong to this case`);
    await put(SELECTORS_AGE, new Uint8Array(selectors));
  }
  const names = await readdir(plain);
  for (const m of state.members) {
    const entries = await folderEntries(join(plain, m.folder), plain);
    for (const extra of names.filter((x) => x !== m.folder && x.startsWith(`${m.folder}_`))) {
      const full = join(plain, extra);
      if ((await stat(full)).isDirectory()) entries.push(...(await folderEntries(full, plain)));
      else entries.push({ name: extra, data: new Uint8Array(await readFile(full)), deflate: true });
    }
    await put(`${ITEMS}/${randomUUID()}.age`, await buildZip(entries, new Date(0)));
  }
  // Public recipients are kept, so captures can be added without a key.
  for (const [name, data] of pubFiles) written[name] = data;
  if (caseKey !== undefined && options.passphrase !== undefined) written[CASEKEY_PASS] = await lockWithKey(new TextEncoder().encode(caseKey), options.passphrase, false);
  let beside: BesideFiles | undefined;
  if (sh !== undefined && caseKey !== undefined) {
    const parts = await split(new TextEncoder().encode(caseKey), n, sh.k);
    // Groups of k over all shares, the last one filled up from before it, so
    // every share is used at least once.
    for (let i = 0; i < n; i += sh.k) if (sha(await combine(parts.slice(Math.min(i, n - sh.k), Math.min(i, n - sh.k) + sh.k))) !== sha(caseKey)) throw new CryptError('bad-share', `${sh.k}/${n}`);
    const shareOf = (i: number): CaseKeyShare => ({ schema: 'print-to-pdf/case-key-share', schemaVersion: 2, caseId: state.info.caseId, variant: sh.variant, k: sh.k, n, index: i + 1, caseKeySha256: sha(caseKey), share: Buffer.from(parts[i] as Uint8Array).toString('base64') });
    for (const [i, holder] of sh.holders.entries()) {
      const { cipher, envelope } = await lockFile(`${SHARES}/${i + 1}.age`, new TextEncoder().encode(JSON.stringify(shareOf(i))), { recipients: [holder] }, env);
      written[`${SHARES}/${i + 1}.age`] = cipher;
      written[envelopeName(`${SHARES}/${i + 1}.age`)] = new TextEncoder().encode(`${JSON.stringify(envelope)}\n`);
    }
    if ((sh.plainCount ?? 0) > 0 && sh.plainOut !== undefined) {
      beside = {
        folder: sh.plainOut,
        files: Array.from({ length: sh.plainCount ?? 0 }, (_, j) => sh.holders.length + j).map((i) => ({ name: `${state.info.caseId}-share-${i + 1}-of-${n}.json`, text: `${JSON.stringify(shareOf(i))}\n` })),
      };
    }
  }
  // Every step that writes into the target is synchronous, so none is still
  // under way in the background when a stop signal takes the folder back.
  const write = (name: string, data: Uint8Array | string): void => {
    mkdirSync(join(target, name, '..'), { recursive: true });
    writeFileSync(join(target, name), data, { flag: 'wx', mode: 0o644 });
  };
  for (const [name, data] of Object.entries(written)) write(name, data);
  // Only time-stamp files become public (main, further and late stamps of
  // a line); nothing else that may lie in the plain stamp folder.
  for (const name of (await readdir(join(plain, CASE_STAMP_FOLDER)).catch(() => [] as string[])).sort()) {
    if (!/^[1-9][0-9]{0,8}(?:\.[2-9]|\.late)?\.tsr$/u.test(name)) continue;
    if (!(await lstat(join(plain, CASE_STAMP_FOLDER, name))).isFile()) continue;
    write(`${SEAL_STAMPS}/${name}`, await readFile(join(plain, CASE_STAMP_FOLDER, name)));
  }
  const lines: string[] = [];
  const add = (body: Omit<SealLine, 'sha256' | 'prev' | 'seq'>): void => {
    const prev = lines.length === 0 ? null : sha(lines[lines.length - 1] as string);
    lines.push(sealLine({ ...body, seq: lines.length + 1, prev } as Omit<SealLine, 'sha256'>));
  };
  for (const [i, e] of logEvents.entries()) {
    const change = e.action === 'added' || e.action === 'removed' ? { change: e.action, captureId: e.captureId as string, manifestSha256: e.manifestSha256 as string } : {};
    add({ schema: 'print-to-pdf/case-seal', schemaVersion: 1, caseId: e.caseId, at: e.at, action: 'event', eventSha256: sha(logLines[i] as string), ...change, members: e.members, root: e.root });
  }
  const last = logEvents[logEvents.length - 1] as CaseEvent;
  const allFiles: Record<string, string> = {};
  for (const [name, data] of Object.entries(written)) allFiles[name] = sha(data);
  add({ schema: 'print-to-pdf/case-seal', schemaVersion: 1, caseId: last.caseId, at: last.at, action: 'locked', members: last.members, root: last.root, ...(deviceFindings === 0 ? {} : { deviceFindings }), ...(chainInvalid === 0 ? {} : { chainInvalid }), files: allFiles });
  // case.json and the signature come before the seal: a case is complete
  // only once its seal is there, and then it is already signed.
  write(CASE_FILE, caseJson);
  const signed = signStatement(statementOf(state.info.caseId, { ...publicPart, sealText: '', stamps: await stampHashes(target) }, lines, last.at), signingKey.secretKey);
  write(`${SIGNATURES}/${signed.statement.seq}.json`, `${JSON.stringify(signed)}\n`);
  write(SEAL_FILE, `${lines.join('\n')}\n`);
  const plainShares = beside?.files.map((f) => join((beside as BesideFiles).folder, f.name));
  const result: EncryptResult = { caseId: state.info.caseId, members: last.members, root: last.root, files: Object.keys(allFiles).length, ...(plainShares === undefined ? {} : { plainShares }), ...(caseRecipientKind === undefined ? {} : { caseRecipientKind }), fingerprint: fingerprintOf(state.info.caseId, signing), ...(deviceFindings === 0 ? {} : { deviceFindings }) };
  return { result, ...(beside === undefined ? {} : { beside }) };
}

/**
 * What: Opens the whole case into a private temporary folder, checks it
 *   fully and removes it again.
 * Why: Before a key holder signs captures added without a key, they must
 *   be what the seal says (log lines, manifests, member count, root);
 *   otherwise a signature would bless a planted or broken state.
 * Security/quality: Private folder (0700), removed afterwards and on a
 *   stop signal; signature problems are tolerated here because this check
 *   is what decides whether a new signature may be given.
 */
async function verifyByOpening(dir: string, keys: CaseKeys, before: Snapshot, lists?: TrustedLists): Promise<void> {
  const staging = await mkdtemp(join(tmpdir(), 'ptp-verify-'));
  const forget = removeOnSignal(staging);
  try {
    await openCase(dir, join(staging, 'case'), keys, lists, { tolerateSignature: true });
  } finally {
    await rm(staging, { recursive: true, force: true });
    forget();
  }
  // What was opened must still be what was checked and will be signed.
  const after = await takeSnapshot(dir).catch(() => undefined);
  if (after === undefined || !sameSnapshot(before, after)) throw new CryptError('state-changed', 'changed while it was being checked');
}

/**
 * What: Opens an encrypted case into a new plain case folder and checks it.
 * Why: To work with a case again, or to hand it over in plain form.
 * Security/quality:
 *   - The seal is checked first; only files the seal lists are opened
 *     (files dropped in later are ignored); each decrypted log line must
 *     have the hash in the seal; the opened case must pass the full case
 *     check.
 *   - The target must be new or empty; it is made private (0700), the
 *     private record keeps mode 0600, and on any failure the target is
 *     removed again, so no partial plain copy stays behind.
 */
export async function openCase(dir: string, target: string, keys: CaseKeys, lists?: TrustedLists, options: { readonly fingerprint?: string; readonly tolerateSignature?: boolean } = {}): Promise<{ members: number; root: string; signatureProblem?: string; deviceProblems?: readonly string[] }> {
  // With an expected fingerprint a signature problem stops the opening (it
  // may be another case); without one the key holder still gets their
  // evidence, with a warning, as the full case check below decides.
  await refuseIncomplete(dir);
  await finishInterrupted(dir);
  // One snapshot: the files opened below are checked against its seal.
  const snapshot = await takeSnapshot(dir).catch(() => {
    throw new CryptError('broken', 'case.json, the seal or a recipient file is missing or unreadable');
  });
  const seal = await checkSeal(dir, lists, options.fingerprint, snapshot);
  // A destruction line counts only if it is signed (or the case has no
  // signing key at all); otherwise it is reported as what it is.
  if (seal.destroyed !== undefined && seal.signature?.state === 'invalid') throw new CryptError('signature', seal.signature.problem ?? 'unsigned-line');
  let signatureProblem: string | undefined = seal.signature?.problem;
  if (seal.destroyed === undefined && seal.structuralOk !== true) throw new CryptError('broken', seal.problem ?? 'seal');
  if (signatureProblem !== undefined && options.fingerprint !== undefined && options.tolerateSignature !== true) throw new CryptError('signature', signatureProblem);
  const info = JSON.parse(new TextDecoder().decode(snapshot.caseJson)) as { caseId: string; encrypted?: { recipients: Array<{ sha256: string }>; signing?: SigningInfo; format?: string } };
  if (info.encrypted === undefined) throw new CryptError('not-encrypted', dir);
  if (seal.destroyed !== undefined && info.encrypted.format !== FORMAT_V2) throw new CryptError('destroyed', seal.destroyed.at);
  const sealLinesNow = linesOf(snapshot.sealText);
  const listedHashes = [...sealLinesNow.map((l) => JSON.parse(l) as SealLine)].reverse().find((s) => s.action === 'locked')?.files ?? {};
  // Every file is read once and must have the hash the seal lists, so what
  // is opened is exactly what was checked (and what a key holder signs).
  const readListed = async (name: string): Promise<Uint8Array> => {
    const data = new Uint8Array(await readFile(join(dir, name)).catch(() => {
      throw new CryptError('broken', `${name} missing`);
    }));
    const want = listedHashes[name];
    if (want !== undefined && sha(data) !== want) throw new CryptError('broken', `${name}: changed`);
    return data;
  };
  const external = (keys.ageIdentityFiles ?? []).length === 0 ? undefined : async (data: Uint8Array): Promise<Uint8Array> => {
    for (const f of keys.ageIdentityFiles ?? []) {
      try {
        return await ageProgram(data, f);
      } catch {
        // try the next identity file
      }
    }
    throw new CryptError('wrong-key', 'age program');
  };
  let openFile: (name: string) => Promise<Uint8Array>;
  if ((info.encrypted as { format?: string }).format === FORMAT_V2) {
    // Format 2: find each file's key in its envelope, then open it.
    // A signed destruction is final; an unsigned one counts only if the
    // case really never had a signing key (checked below through the case's
    // own key, when that key still exists).
    if (seal.destroyed !== undefined && seal.signature?.state === 'valid') throw new CryptError('destroyed', seal.destroyed.at);
    const { opening, downgrade } = await resolveKeys(dir, info, keys, external).catch((error: unknown) => {
      if (seal.destroyed !== undefined) throw new CryptError('destroyed', seal.destroyed.at);
      throw error;
    });
    if (opening.caseKey === undefined && (opening.pqIdentities ?? []).length === 0 && (opening.mceSecretKeys ?? []).length === 0 && external === undefined) throw new CryptError('no-key', dir);
    // A downgraded public part (see resolveKeys): with a fingerprint or a
    // destruction line it stops the opening; otherwise the key holder still
    // gets their evidence, with a warning.
    if (downgrade !== undefined) {
      signatureProblem = downgrade;
      if (options.fingerprint !== undefined || seal.destroyed !== undefined) throw new CryptError('signature', downgrade);
    }
    if (seal.destroyed !== undefined) throw new CryptError('destroyed', seal.destroyed.at);
    openFile = async (name) => {
      let envelope: Envelope;
      try {
        envelope = JSON.parse(new TextDecoder().decode(await readListed(envelopeName(name)))) as Envelope;
      } catch (error) {
        throw error instanceof CryptError ? error : new CryptError('broken', `envelope of ${name}`);
      }
      if (envelope.file !== name) throw new CryptError('broken', `envelope of ${name}`);
      const fileKey = await fileKeyOf(envelope, opening);
      if (fileKey === undefined) throw new CryptError('wrong-key', dir);
      return openWithKey(await readListed(name), fileKey).catch(() => {
        throw new CryptError('broken', `${name}: cannot be decrypted`);
      });
    };
  } else {
    // Format 1 (version 0.18): files encrypted to age recipients directly.
    const d = new Decrypter();
    for (const id of keys.identities ?? []) d.addIdentity(id);
    if (keys.passphrase !== undefined) {
      const wrapped = await readFile(join(dir, PASS_AGE)).catch(() => undefined);
      if (wrapped === undefined) throw new CryptError('wrong-key', 'no passphrase on this case');
      const p = new Decrypter();
      p.addPassphrase(keys.passphrase);
      try {
        d.addIdentity(new TextDecoder().decode(await p.decrypt(new Uint8Array(wrapped))));
      } catch {
        throw new CryptError('wrong-key', 'passphrase');
      }
    }
    if ((keys.shares ?? []).length > 0) d.addIdentity(await sharedIdentity(info.caseId, keys.shares ?? [], info.encrypted.recipients.map((r) => r.sha256)));
    const hasKey = (keys.identities ?? []).length > 0 || keys.passphrase !== undefined || (keys.shares ?? []).length > 0;
    if (!hasKey && external === undefined) throw new CryptError('no-key', dir);
    if (seal.destroyed !== undefined) throw new CryptError('destroyed', seal.destroyed.at);
    openFile = async (name) => {
      const data = await readListed(name);
      if (hasKey) {
        try {
          return await d.decrypt(data);
        } catch {
          if (external === undefined) throw new CryptError('wrong-key', dir);
        }
      }
      if (external !== undefined) return external(data);
      throw new CryptError('wrong-key', dir);
    };
  }
  await mkdir(target, { recursive: true, mode: 0o700 });
  if ((await readdir(target)).some((n) => !n.startsWith('.'))) throw new CryptError('exists', target);
  await chmod(target, 0o700);
  try {
    return { ...(await openInto(target, info.caseId, sealLinesNow, dir, openFile, info.encrypted.format === FORMAT_V2, lists)), ...(signatureProblem === undefined ? {} : { signatureProblem }) };
  } catch (error) {
    // The target was empty before; nothing of a failed opening stays.
    for (const n of await readdir(target).catch(() => [] as string[])) if (!n.startsWith('.')) await rm(join(target, n), { recursive: true, force: true }).catch(() => undefined);
    throw error;
  }
}

/**
 * What: Second half of openCase: decrypts the listed files into the target.
 * Why: The same for both formats, except that the first one has no public
 *   leaves in its seal ("leaves" is then false).
 * Security/quality: Count and root of every line are compared in both; only
 *   the second format may be asked for leaves, and there none may be missing.
 */
async function openInto(target: string, caseId: string, sealText: readonly string[], dir: string, openFile: (name: string) => Promise<Uint8Array>, leaves: boolean, lists?: TrustedLists): Promise<{ members: number; root: string; deviceProblems?: readonly string[] }> {
  const allSeals = sealText.map((l) => JSON.parse(l) as SealLine);
  const listed = Object.keys([...allSeals].reverse().find((s) => s.action === 'locked')?.files ?? {});
  // The first lines are in log.age; lines appended later each have a file.
  const logLines = new TextDecoder().decode(await openFile(LOG_AGE)).split('\n').filter((l) => l !== '');
  const later = listed.filter((n) => new RegExp(`^${LOG_DIR}/\\d+\\.age$`, 'u').test(n)).sort((a, b) => Number.parseInt(a.slice(LOG_DIR.length + 1), 10) - Number.parseInt(b.slice(LOG_DIR.length + 1), 10));
  // A later log file holds its line, and, when a device wrote it, the
  // device signature and record (see logFileText); nothing else.
  const deviceParts: Array<{ readonly line: string; readonly signature: string; readonly record: string }> = [];
  for (const name of later) {
    const [line, signature, record] = logFileParts(new TextDecoder().decode(await openFile(name)), name);
    logLines.push(line);
    if (signature !== undefined && record !== undefined) deviceParts.push({ line, signature, record });
  }
  const log = new TextEncoder().encode(`${logLines.join('\n')}\n`);
  const sealLines = allSeals.filter((s) => s.action === 'event');
  if (logLines.length !== sealLines.length || logLines.some((l, i) => sha(l) !== sealLines[i]?.eventSha256)) throw new CryptError('broken', 'log does not match the seal');
  // The public leaves in the seal must say what the log says.
  for (const [i, l] of logLines.entries()) {
    const ev = JSON.parse(l) as CaseEvent;
    const s = sealLines[i] as SealLine;
    if (s.members !== ev.members || s.root !== ev.root) throw new CryptError('broken', `seal line ${s.seq} does not match the log`);
    if (s.change !== undefined && (s.change !== ev.action || s.captureId !== ev.captureId || s.manifestSha256 !== ev.manifestSha256)) throw new CryptError('broken', `seal line ${s.seq} does not match the log`);
    // Every change of the members shows in the seal, and only those.
    if (leaves && (ev.action === 'added' || ev.action === 'removed') !== (s.change !== undefined)) throw new CryptError('broken', `seal line ${s.seq} does not match the log`);
  }
  if (!(await checkCaseLog(logLines.join('\n'), caseId)).ok) throw new CryptError('broken', 'log');
  await writeFile(join(target, CASE_FILE), await openFile(INFO_AGE), { flag: 'wx', mode: 0o644 });
  await writeFile(join(target, CASE_LOG_FILE), log, { flag: 'wx', mode: 0o644 });
  await restoreSignatures(target, listed.includes(LOG_SIGNATURES_AGE) ? await openFile(LOG_SIGNATURES_AGE) : undefined, deviceParts);
  // The selector list comes back private (0600), as the search tools write
  // it; it must name this case.
  if (listed.includes(SELECTORS_AGE)) {
    const selectors = await openFile(SELECTORS_AGE);
    if (!isSelectorListOf(selectors, caseId)) throw new CryptError('broken', `${SELECTORS_AGE}: not the selector list of this case`);
    await writeFile(join(target, SELECTORS_PLAIN), selectors, { flag: 'wx', mode: 0o600 });
  }
  // Only real time-stamp files are taken over (no system files or links):
  // the main stamp of each event, further authorities' stamps and stamps
  // added later.
  for (const n of (await readdir(join(dir, SEAL_STAMPS)).catch(() => [] as string[])).filter((x) => /^\d+(\.[2-9]|\.late)?\.tsr$/u.test(x))) {
    const info = await lstat(join(dir, SEAL_STAMPS, n)).catch(() => undefined);
    if (info?.isFile() !== true) continue;
    await mkdir(join(target, CASE_STAMP_FOLDER), { recursive: true });
    await writeFile(join(target, CASE_STAMP_FOLDER, n), await readFile(join(dir, SEAL_STAMPS, n)), { flag: 'wx', mode: 0o644 });
  }
  for (const name of listed.filter((n) => n.startsWith(`${ITEMS}/`) && n.endsWith('.age')).sort()) {
    const zip = openZip(await openFile(name));
    for (const entry of zip.names) {
      const top = entry.split('/')[0] as string;
      // Only capture folders and their side files may come out of an item.
      if (!isBundleFolderName(top) && !isBundleFolderName(top.replace(/_(custody(\.jsonl)?|private\.json)$/u, ''))) throw new CryptError('broken', `unexpected entry ${entry}`);
      const out = join(target, ...entry.split('/'));
      await mkdir(join(out, '..'), { recursive: true });
      await writeFile(out, zip.read(entry) as Uint8Array, { flag: 'wx', mode: top.endsWith('_private.json') ? 0o600 : 0o644 });
    }
  }
  const check = await checkCase(target, lists);
  // Device findings alone (a revoked device's later lines, a broken device
  // signature) never stop the opening: anyone with write access could add
  // such a line and would otherwise lock the key holders out of their own
  // evidence. They are reported; the opened copy's check shows them too.
  const onlyDevices = onlyDeviceFindings(check);
  if (!check.ok && !onlyDevices) throw new CryptError('broken', 'opened case fails the case check');
  return { members: check.members, root: check.root ?? '', ...(onlyDevices ? { deviceProblems: check.devices?.problems ?? [] } : {}) };
}


/**
 * What: Writes the device signatures of the case log lines into the opened
 *   case's signature folder: those carried in the encrypted ZIP, and those
 *   kept with later lines inside their log files.
 * Why: The opened copy must show which device wrote each line, exactly as
 *   the plain case did before it was encrypted; "case check" then checks
 *   every signature against its line and the device register.
 * Security/quality:
 *   - Only flat signature names come out of the ZIP (written by key
 *     holders when encrypting); an odd name stops the opening.
 *   - A signature kept with a line (which anyone with the public
 *     recipients could add) is written only if it names that line's device
 *     and the hash of exactly that line, with that device's record;
 *     otherwise it is left out and the check of the opened case reports
 *     the line. The first record of a device stays. Device findings never
 *     stop the opening (see openInto).
 */
async function restoreSignatures(target: string, zipData: Uint8Array | undefined, deviceParts: ReadonlyArray<{ readonly line: string; readonly signature: string; readonly record: string }>): Promise<void> {
  const folder = join(target, CASE_SIGNATURE_FOLDER);
  // Records: the first one of a device stays; a different one later is not
  // written (the check then finds the lines it does not fit).
  const putRecord = async (name: string, data: Uint8Array): Promise<void> => {
    await mkdir(folder, { recursive: true });
    await writeFile(join(folder, name), data, { flag: 'wx', mode: 0o644 }).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== 'EEXIST') throw error;
    });
  };
  if (zipData !== undefined) {
    const zip = openZip(zipData);
    for (const entry of zip.names) {
      // This file is written by key holders only (when encrypting); an odd
      // entry means it was not made by this tool.
      if (!isSignatureFileName(entry)) throw new CryptError('broken', `${LOG_SIGNATURES_AGE}: unexpected entry ${entry}`);
      if (entry.startsWith('device-')) await putRecord(entry, zip.read(entry) as Uint8Array);
      else {
        await mkdir(folder, { recursive: true });
        await writeFile(join(folder, entry), zip.read(entry) as Uint8Array, { flag: 'wx', mode: 0o644 });
      }
    }
  }
  for (const p of deviceParts) {
    const event = JSON.parse(p.line) as CaseEvent;
    let signature: DeviceSignature | undefined;
    let record: DeviceRecord | undefined;
    try {
      signature = JSON.parse(p.signature) as DeviceSignature;
      record = JSON.parse(p.record) as DeviceRecord;
    } catch {
      signature = undefined;
    }
    // Anyone with the public recipients can add a line with a signature
    // part; one that does not fit is left out, so the check of the opened
    // case reports the line as unsigned instead of the opening failing.
    if (signature === undefined || record === undefined || event.device === undefined || deviceSignatureProblem(signature) !== undefined || deviceRecordProblem(record) !== undefined || signature.deviceId !== event.device || record.deviceId !== event.device || signature.lineSha256 !== sha(p.line)) continue;
    await mkdir(folder, { recursive: true });
    // The signature kept with the line wins over anything of that number
    // carried from before (a leftover).
    await writeFile(join(folder, lineSignatureName(event.seq)), `${JSON.stringify(signature)}\n`, { mode: 0o644 });
    await putRecord(deviceRecordName(event.device), new TextEncoder().encode(`${JSON.stringify(record, null, 2)}\n`));
  }
}


/**
 * What: Adds one capture to an encrypted case without any key that opens
 *   the case: the new log line and the capture are encrypted to the case's
 *   public recipients, and the seal is extended.
 * Why: In the high-risk level a device that captures should hold nothing
 *   that opens the case; even under pressure, earlier captures stay locked.
 * Security/quality:
 *   - The seal must be intact; the new line follows from its public data.
 *   - The capture must pass the folder check; it is packed with its chain
 *     of custody and private record (if next to it) and encrypted at once.
 *   - New files are created new; leftovers of an interrupted earlier run
 *     (files the seal does not list) are removed first. The seal gets an
 *     event line and a new "locked" line listing every file's hash; it is
 *     replaced only if nobody changed it meanwhile.
 *   - The caller removes the plain capture afterwards.
 */
async function appendUnlocked(
  dir: string,
  capture: string,
  options: {
    readonly actor?: string;
    /** Part the actor played (see PERFORMER_ROLES), as with unencrypted cases. */
    readonly performerRole?: PerformerRole;
    readonly now?: Date;
    /** Main stamp, and with --timestamp-all those of further authorities. */
    readonly stamp?: (line: Uint8Array) => Promise<{ readonly response: Uint8Array; readonly genTime: Date; readonly extra?: readonly Uint8Array[] } | undefined>;
    readonly lists?: TrustedLists;
    /** Fingerprint the case must have (pinned on this device or given). */
    readonly fingerprint?: string;
    /** The state this device saw last; the seal must continue it. */
    readonly pin?: Pin;
  },
  env: NodeJS.ProcessEnv = process.env,
): Promise<{ event: CaseEvent; stampedAt?: Date; stampFailed?: true; pin?: Pin }> {
  // Checked again under the lock: the signature must cover the recipients
  // used below, and the case must continue what this device saw before.
  // One snapshot of the public part: it is checked, and the recipients
  // used below come from exactly these bytes.
  const { snapshot, seal, info, lines: snapLines } = await inspectCase(dir, { signature: 'must-hold', format2: true, ...(options.lists === undefined ? {} : { lists: options.lists }), ...(options.fingerprint === undefined ? {} : { fingerprint: options.fingerprint }) });
  if (!seal.ok) throw new CryptError('broken', seal.problem ?? 'seal');
  if (options.pin !== undefined && !continuesPin(options.pin, snapLines)) throw new CryptError('signature', 'rolled-back');
  // The public recipients kept in the case are all that is needed.
  const recipients = publicRecipients(snapshot, info);
  if (recipients.length === 0) throw new CryptError('no-key', 'this case has no public recipients; captures need the case key');
  const lines = snapLines;
  const seals = lines.map((l) => JSON.parse(l) as SealLine);
  const events = seals.filter((s) => s.action === 'event');
  const lastEvent = events[events.length - 1];
  if (lastEvent?.eventSha256 === undefined) throw new CryptError('broken', 'seal');
  let members: CaseMember[] = [];
  for (const s of events) {
    if (s.change === 'added' && s.captureId !== undefined && s.manifestSha256 !== undefined) members.push({ captureId: s.captureId, manifestSha256: s.manifestSha256, folder: 'x' });
    if (s.change === 'removed') members = members.filter((m) => m.captureId !== s.captureId);
  }
  const { checkFolder } = await import('./check.ts');
  if (!(await checkFolder(capture, undefined, options.lists)).ok) throw new CryptError('broken', 'the capture fails the folder check');
  const manifest = await readFile(join(capture, MANIFEST_NAME));
  const captureId = (JSON.parse(manifest.toString('utf8')) as { captureId?: unknown }).captureId;
  if (typeof captureId !== 'string') throw new CryptError('broken', 'capture without identifier');
  const folder = capture.split(/[\\/]/u).filter((p) => p !== '').pop() as string;
  const now = options.now ?? new Date();
  // With a device key the line names the device; its signature is locked
  // inside the line's own file (see logFileText). The register is locked
  // too, so whether the device may write here is shown when the case is
  // opened and checked, not here.
  const key = activeDevice();
  // As in unencrypted cases, the event names the head of the capture's
  // chain, so a chain cut back or rewritten later shows in the opened case.
  const chainText = await readFile(join(capture, '..', custodyFileName(folder)), 'utf8').catch(() => undefined);
  const chainCheck = chainText === undefined ? undefined : await checkCustody(chainText, { captureId });
  const head = chainCheck?.ok === true ? chainCheck.events[chainCheck.events.length - 1] : undefined;
  const next = await nextCaseLineAfter({ seq: events.length, sha256: lastEvent.eventSha256 }, members, {
    at: formatIsoWithOffset(now, localOffsetMinutes(now)),
    caseId: info.caseId,
    action: 'added',
    member: { captureId, manifestSha256: sha(manifest), folder },
    ...(options.actor === undefined ? {} : { actor: options.actor }),
    ...(key === undefined ? {} : { device: key.record.deviceId }),
    ...(options.performerRole === undefined ? {} : { performerRole: options.performerRole }),
    ...(head === undefined ? {} : { custodyHead: { seq: head.seq, sha256: head.sha256 } }),
  });
  const event = JSON.parse(next.line) as CaseEvent;
  const side = join(capture, '..');
  const entries = await folderEntries(capture, side);
  for (const extra of (await readdir(side)).filter((n) => n !== folder && n.startsWith(`${folder}_`))) {
    const full = join(side, extra);
    if ((await stat(full)).isDirectory()) entries.push(...(await folderEntries(full, side)));
    else entries.push({ name: extra, data: new Uint8Array(await readFile(full)), deflate: true });
  }
  const lineFile = `${LOG_DIR}/${event.seq}.age`;
  const itemFile = `${ITEMS}/${randomUUID()}.age`;
  const newFiles: Record<string, Uint8Array> = {};
  for (const [name, data] of [[lineFile, new TextEncoder().encode(logFileText(next.line, key))], [itemFile, await buildZip(entries, new Date(0))]] as const) {
    const { cipher, envelope } = await lockFile(name, data, { recipients }, env);
    newFiles[name] = cipher;
    newFiles[envelopeName(name)] = new TextEncoder().encode(`${JSON.stringify(envelope)}\n`);
  }
  // The time-stamp is fetched before anything is written, so a slow or
  // interrupted request leaves the case untouched.
  let stamp: { readonly response: Uint8Array; readonly genTime: Date; readonly extra?: readonly Uint8Array[] } | undefined;
  let stampFailed = false;
  if (options.stamp !== undefined) {
    stamp = await options.stamp(new TextEncoder().encode(next.line)).catch(() => undefined);
    if (stamp === undefined) stampFailed = true;
  }
  for (const name of seal.unlisted ?? []) if (name === lineFile || name === envelopeName(lineFile)) await rm(join(dir, name), { force: true });
  for (const [name, data] of Object.entries(newFiles)) {
    await mkdir(join(dir, name, '..'), { recursive: true });
    await writeFile(join(dir, name), data, { flag: 'wx', mode: 0o644 });
  }
  const previousFiles = [...seals].reverse().find((s) => s.action === 'locked')?.files ?? {};
  const out = [...lines];
  const push = (body: Omit<SealLine, 'sha256' | 'prev' | 'seq'>): void => {
    out.push(sealLine({ ...body, seq: out.length + 1, prev: sha(out[out.length - 1] as string) } as Omit<SealLine, 'sha256'>));
  };
  push({ schema: 'print-to-pdf/case-seal', schemaVersion: 1, caseId: info.caseId, at: event.at, action: 'event', eventSha256: sha(next.line), change: 'added', captureId, manifestSha256: sha(manifest), members: event.members, root: event.root });
  push({ schema: 'print-to-pdf/case-seal', schemaVersion: 1, caseId: info.caseId, at: event.at, action: 'locked', reason: 'appended', members: event.members, root: event.root, files: { ...previousFiles, ...Object.fromEntries(Object.entries(newFiles).map(([name, data]) => [name, sha(data)])) } });
  // Written to a new file and then renamed, so a crash never leaves half a seal.
  await replaceSeal(dir, lines, out);
  // The stamp file follows the seal, so it never points at a missing line.
  let stampedAt: Date | undefined;
  if (stamp !== undefined) {
    try {
      await mkdir(join(dir, SEAL_STAMPS), { recursive: true });
      const tmp = join(dir, SEAL_STAMPS, `${event.seq}.tsr.${randomUUID()}.tmp`);
      await writeFile(tmp, stamp.response, { flag: 'wx', mode: 0o644 });
      await rename(tmp, join(dir, SEAL_STAMPS, `${event.seq}.tsr`));
      stampedAt = stamp.genTime;
      // Further authorities' stamps (--timestamp-all) go next to it; one
      // that cannot be written is skipped, the main stamp decides.
      for (const [i, more] of (stamp.extra ?? []).slice(0, MAX_EVENT_STAMPS - 1).entries()) {
        const name = `${event.seq}.${i + 2}.tsr`;
        const extraTmp = join(dir, SEAL_STAMPS, `${name}.${randomUUID()}.tmp`);
        await writeFile(extraTmp, more, { flag: 'wx', mode: 0o644 })
          .then(() => rename(extraTmp, join(dir, SEAL_STAMPS, name)))
          .catch(() => rm(extraTmp, { force: true }));
      }
    } catch {
      stampFailed = true;
    }
  }
  // A pin is returned only for the fingerprint the caller expected.
  const fp = options.fingerprint !== undefined && seal.signature?.matches === true ? seal.signature.fingerprint : undefined;
  return { event, ...(stampedAt === undefined ? {} : { stampedAt }), ...(stampFailed ? { stampFailed: true as const } : {}), ...(fp === undefined ? {} : { pin: pinAt(fp, out, options.pin?.verified ?? false) }) };
}

/** A case log opened with the key: its lines, checked events and members. */
export interface OpenedLog {
  readonly caseId: string;
  readonly lines: readonly string[];
  readonly events: readonly CaseEvent[];
  readonly members: readonly CaseMember[];
}

/**
 * What: Decrypts the case log of an encrypted case (log.age and every
 *   later log file the seal lists) and checks it.
 * Why: Key-holder events need the log itself: a receipt names the open
 *   hand-over, a device registration the register, and a new line follows
 *   the last one.
 * Security/quality: Only files the newest "locked" line lists, each with
 *   that hash; every line must have the hash its seal "event" line names,
 *   in order; the whole log must pass the case log check. Plain text stays
 *   in memory.
 */
async function readLockedLog(dir: string, info: CaseInfo, seals: readonly SealLine[], opening: OpeningKeys, env: NodeJS.ProcessEnv): Promise<OpenedLog> {
  const files = [...seals].reverse().find((s) => s.action === 'locked')?.files ?? {};
  const read = async (name: string): Promise<Uint8Array> => {
    const data = await readFile(join(dir, name)).catch(() => undefined);
    if (data === undefined || files[name] === undefined || sha(data) !== files[name]) throw new CryptError('broken', `${name}: missing or changed`);
    return new Uint8Array(data);
  };
  const open = async (name: string): Promise<string> => {
    let envelope: Envelope;
    try {
      envelope = JSON.parse(new TextDecoder().decode(await read(envelopeName(name)))) as Envelope;
    } catch (error) {
      throw error instanceof CryptError ? error : new CryptError('broken', `envelope of ${name}`);
    }
    if (envelope.file !== name) throw new CryptError('broken', `envelope of ${name}`);
    const fileKey = await fileKeyOf(envelope, opening, env).catch((error: unknown) => {
      if (error instanceof KeyError && error.reason === 'no-mceliece') throw error;
      return undefined;
    });
    if (fileKey === undefined) throw new CryptError('wrong-key', dir);
    const data = await read(name);
    return new TextDecoder().decode(await openWithKey(data, fileKey).catch(() => {
      throw new CryptError('broken', `${name}: cannot be decrypted`);
    }));
  };
  const lines = linesOf(await open(LOG_AGE));
  const later = Object.keys(files).filter((n) => new RegExp(`^${LOG_DIR}/\\d+\\.age$`, 'u').test(n)).sort((a, b) => Number.parseInt(a.slice(LOG_DIR.length + 1), 10) - Number.parseInt(b.slice(LOG_DIR.length + 1), 10));
  for (const name of later) {
    lines.push(logFileParts(await open(name), name)[0]);
  }
  const eventSeals = seals.filter((s) => s.action === 'event');
  if (lines.length !== eventSeals.length || lines.some((l, i) => sha(l) !== eventSeals[i]?.eventSha256)) throw new CryptError('broken', 'log does not match the seal');
  const check = await checkCaseLog(lines.join('\n'), info.caseId);
  if (!check.ok) throw new CryptError('broken', `log: ${check.problem ?? ''}`);
  return { caseId: info.caseId, lines, events: check.events, members: check.members };
}

/** Actions a key holder may add to an encrypted case as events. */
const KEYHOLDER_ACTIONS: ReadonlySet<string> = new Set(['handed-over', 'received', 'role-assigned', 'role-revoked', 'device-added', 'device-revoked', 'opened-read', 'shares-combined', 'rekeyed']);

/** What builds the new lines from the opened log. */
type EventMaker = (log: OpenedLog, context: { readonly info: CaseInfo; readonly opening: OpeningKeys }) => readonly CaseFields[] | Promise<readonly CaseFields[]>;

/** Outcome of a key holder's event step. */
export type RecordResult = { readonly events: readonly CaseEvent[]; readonly fingerprint: string; readonly seq: number } | { readonly skipped: string };

/**
 * What: Adds one or more case log lines to an encrypted case as a key
 *   holder's step: a new encrypted log file per line, an "event" seal line
 *   per line and one "locked" line with the reason "event", all signed
 *   with the case's signing key before anything is written.
 * Why: Hand-over, receipt, roles, the device register, opening and
 *   rekeying belong in the stamped log of an encrypted case as much as in
 *   a plain one. Unlike captures, these lines need a key holder: they are
 *   covered by a signature, so nobody without a key can add, drop or
 *   reorder them.
 * Security/quality:
 *   - The case must pass the full check with its signature holding; the
 *     signing key must be trusted (anchored by the case key or a known
 *     fingerprint); captures added without a key are opened and checked
 *     first, as the new signature confirms them too.
 *   - The log is decrypted and checked; new lines are built from it with
 *     a random value each (so a signature made first never fits a line
 *     rebuilt later) and, with a device key, the device's signature,
 *     locked inside the line's file. A revoked device writes nothing.
 *   - Lines are encrypted like captures added without a key (to the
 *     case's public recipients, which the signature covers). Files are
 *     created new; leftovers of a run cut short with the same names are
 *     removed first; the seal is replaced only if nobody changed it.
 *   - With "optional", a case this step cannot sign (no signing key, a
 *     signature problem, an untrusted key, an older format) is reported
 *     back instead of refused; problems while writing always stop.
 *   - Call only inside withCaseLock.
 */
async function recordUnlocked(dir: string, keys: CaseKeys, make: EventMaker, options: RecordOptions, env: NodeJS.ProcessEnv): Promise<RecordResult> {
  const prepared = await prepareRecord(dir, keys, make, options, env);
  if ('skipped' in prepared) return prepared;
  await writeRecord(dir, prepared);
  return prepared.result;
}

/** Options of a key holder's event step. */
export interface RecordOptions {
  readonly lists?: TrustedLists;
  readonly fingerprint?: string;
  readonly now?: Date;
  readonly optional?: boolean;
}

/** A key holder's event step, signed and encrypted, but not written yet. */
export interface PreparedRecord {
  /** The public state it was made for; it fits no other one. */
  readonly base: Snapshot;
  readonly before: readonly string[];
  readonly after: readonly string[];
  readonly files: Readonly<Record<string, Uint8Array>>;
  /** Files of a run cut short that would be in the way, as they were when the step was prepared. */
  readonly stale: ReadonlyArray<readonly [name: string, mark: string]>;
  readonly signed: SignedStatement;
  readonly result: Exclude<RecordResult, { readonly skipped: string }>;
}

/**
 * What: Writes a prepared step: its signature, its files, then the seal.
 * Why: Kept apart from the preparing, so it is short and can run under a
 *   lock that is already held.
 * Security/quality: Call only inside withCaseLock and only while the case
 *   is still in the state the step was prepared for ("base"). The seal is
 *   compared before the signature is written: a program that ignores the
 *   lock (a folder sync, say) may have added a line with a signature of the
 *   same number, which must be neither replaced nor removed. The same goes
 *   for its files: one in the way is removed only if it is as it was when
 *   the step was prepared. If the step fails, the files it made go again,
 *   each only while it still holds what this step wrote.
 */
export async function writeRecord(dir: string, p: PreparedRecord): Promise<void> {
  if ((await readFile(join(dir, SEAL_FILE), 'utf8')) !== `${p.before.join('\n')}\n`) throw new CryptError('state-changed', SEAL_FILE);
  for (const [name, mark] of p.stale) {
    const now = await markOf(join(dir, name));
    if (now !== undefined && now !== mark) throw new CryptError('state-changed', name);
  }
  const made: Array<readonly [path: string, data: Uint8Array]> = [];
  await preparedStep(dir, p.signed, async () => {
    try {
      for (const [name] of p.stale) await rm(join(dir, name), { force: true });
      for (const [name, data] of Object.entries(p.files)) {
        await mkdir(join(dir, name, '..'), { recursive: true });
        const handle = await open(join(dir, name), 'wx', 0o644);
        made.push([join(dir, name), data]);
        try {
          await handle.writeFile(data);
        } finally {
          await handle.close();
        }
      }
      await replaceSeal(dir, p.before, p.after);
    } catch (error) {
      await removeUnsealed(dir, p.after, made);
      throw error;
    }
  });
}

/**
 * What: Removes the files a failed step made, if the seal does not have the
 *   step's lines.
 * Why: They would look like files of someone else's step that is still on
 *   its way, and be in the way of the next one.
 * Security/quality: A file goes only while it holds a beginning of what this
 *   step wrote (a full disk cuts it short), so one that was replaced
 *   meanwhile stays. If the seal cannot be read, everything stays.
 */
async function removeUnsealed(dir: string, after: readonly string[], made: ReadonlyArray<readonly [path: string, data: Uint8Array]>): Promise<void> {
  const seal = await readFile(join(dir, SEAL_FILE), 'utf8').catch(() => undefined);
  if (seal === undefined || seal.startsWith(`${after.join('\n')}\n`)) return;
  for (const [path, data] of made) {
    const now = await readFile(path).catch(() => undefined);
    if (now !== undefined && now.equals(data.subarray(0, now.length))) await rm(path, { force: true }).catch(() => undefined);
  }
}

/**
 * What: A mark by which a file is recognised as unchanged: the hash of its
 *   content; for anything but a plain, readable file what the system says
 *   about it. Nothing if it is not there.
 * Why: Files the seal does not list must be compared, too, whatever they
 *   are; one that cannot be read must not keep a case from being rekeyed.
 * Security/quality: Links are not followed. Never throws.
 */
async function markOf(path: string): Promise<string | undefined> {
  const info = await lstat(path, { bigint: true }).catch(() => undefined);
  if (info === undefined) return undefined;
  const known = `${info.mode} ${info.size} ${info.mtimeNs}`;
  return info.isFile() ? readFile(path).then((data) => sha(new Uint8Array(data)), () => known) : info.isDirectory() ? 'folder' : known;
}

/** A case whose signing key a key holder has proved to hold, as needed to sign a further step. */
interface SignableCase {
  readonly inspected: Inspected;
  readonly opening: OpeningKeys;
  readonly secretKey: string;
}

/**
 * What: Checks a case and the keys for a further signed step, and gives back
 *   its state and its signing key.
 * Why: The same checks go before every signed step, whether it brings
 *   encrypted log lines or only seal lines.
 * Security/quality: The signature must hold, the keys must open the case and
 *   the signing key must be the one they vouch for; captures added without a
 *   key are checked by opening them. Nothing is changed.
 */
async function openForSigning(dir: string, keys: CaseKeys, options: RecordOptions, env: NodeJS.ProcessEnv): Promise<SignableCase | { readonly skipped: string }> {
  let found: SignableCase;
  try {
    const inspected = await inspectCase(dir, { signature: 'must-hold', format2: true, ...(options.lists === undefined ? {} : { lists: options.lists }), ...(options.fingerprint === undefined ? {} : { fingerprint: options.fingerprint }) });
    const resolved = await resolveKeys(dir, inspected.info, keys, undefined, env);
    if (resolved.downgrade !== undefined) throw downgradeError(resolved.downgrade);
    if (inspected.seal.signature?.state !== 'valid') throw new CryptError('not-anchored', 'this case has no signing key; to add one, run case sign with --add-signing-key');
    found = { inspected, opening: resolved.opening, secretKey: (await trustedSigning(dir, inspected.info.caseId, inspected.snapshot, resolved.opening, options.fingerprint, env)).secretKey };
  } catch (error) {
    if (options.optional === true && error instanceof CryptError) return { skipped: `${error.reason}: ${error.message}` };
    throw error;
  }
  if ((found.inspected.seal.signature?.unsignedCaptures ?? 0) > 0) await verifyByOpening(dir, keys, found.inspected.snapshot, options.lists);
  return found;
}

/** What a seal line says itself; its number, its case and the hashes that chain it are added when it is written. */
type SealEntry = Omit<SealLine, 'sha256' | 'prev' | 'seq' | 'schema' | 'schemaVersion' | 'caseId'>;

/**
 * What: Prepares a signed step from finished seal lines and the files that
 *   go with them, if any. Changes nothing in the case.
 * Why: Some steps have nothing to encrypt: a line that only the seal holds
 *   must be possible also when nothing can be sealed to the recipients (a
 *   program is missing, or the case names none).
 * Security/quality: The lines are chained to the state that was checked and
 *   signed over it, so the step fits no other state.
 */
async function signLines(dir: string, from: SignableCase, entries: readonly SealEntry[], files: Readonly<Record<string, Uint8Array>>, events: readonly CaseEvent[], at: string): Promise<PreparedRecord> {
  const { snapshot, seal, info, lines } = from.inspected;
  if (entries.length === 0) throw new CryptError('broken', 'no seal line to sign');
  const stale: Array<readonly [string, string]> = [];
  for (const name of seal.unlisted ?? []) {
    const mark = files[name] === undefined ? undefined : await markOf(join(dir, name));
    if (mark !== undefined) stale.push([name, mark]);
  }
  const after = [...lines];
  for (const entry of entries) after.push(sealLine({ schema: 'print-to-pdf/case-seal', schemaVersion: 1, caseId: info.caseId, ...entry, seq: after.length + 1, prev: sha(after[after.length - 1] as string) }));
  return {
    base: snapshot,
    before: lines,
    after,
    files,
    stale,
    signed: signStatement(statementOf(info.caseId, snapshot, after, at), from.secretKey),
    result: { events, fingerprint: fingerprintOf(info.caseId, info.encrypted?.signing as SigningInfo), seq: after.length },
  };
}

/** What the caller of prepareSealLines says in a line: the reason and, if any, fields of its own; never the state of the case. */
export type SealNote = Omit<SealEntry, 'at' | 'action' | 'nonce' | 'members' | 'root' | 'files' | 'eventSha256' | 'change' | 'captureId' | 'manifestSha256' | 'destroyed'> & { readonly reason: NonNullable<SealLine['reason']> };
/** The only fields of a seal line a caller of prepareSealLines may set. */
const NOTE_FIELDS: ReadonlySet<string> = new Set<keyof SealNote>(['reason', 'deviceFindings', 'chainInvalid', 'note']);

/**
 * What: Prepares a step that adds only seal lines ("locked"), without any
 *   encrypted file, in memory (see signLines).
 * Why: A key holder can then always leave a signed line, also where the
 *   encrypted log line of an event step cannot be made.
 * Security/quality: The same checks as every signed step (openForSigning).
 *   Whoever writes it must compare the case with "base" first, under the
 *   lock. The number of captures, the root and the list of files are taken
 *   from the seal here and cannot be given: a line that says something else
 *   would be signed, pass the check, and the case would not open any more.
 *   So "make" gets a copy of the lines, and only fields it may set, with a
 *   plain text or number, are taken from what it gives back.
 *   Not checked here: whether the case has revoked this device. Only the
 *   encrypted log says so, and this step must work where the log cannot be
 *   read; a caller that can read it must ask itself (see prepareRecord).
 */
export async function prepareSealLines(dir: string, keys: CaseKeys, make: (seals: readonly SealLine[], at: string) => readonly SealNote[], options: RecordOptions = {}, env: NodeJS.ProcessEnv = process.env): Promise<PreparedRecord | { readonly skipped: string }> {
  const from = await openForSigning(dir, keys, options, env);
  if ('skipped' in from) return from;
  const now = options.now ?? new Date();
  const at = formatIsoWithOffset(now, localOffsetMinutes(now));
  const { seals } = from.inspected;
  const last = seals[seals.length - 1];
  const files = [...seals].reverse().find((s) => s.action === 'locked')?.files;
  if (last === undefined || files === undefined) throw new CryptError('broken', 'no "locked" line');
  const notes = make(structuredClone(seals), at).map((note): SealNote => ({ ...note }));
  const odd = notes.flatMap((note) => Object.entries(note)).find(([name, value]) => !NOTE_FIELDS.has(name) || !['string', 'number'].includes(typeof value))?.[0];
  if (odd !== undefined) throw new CryptError('broken', `a seal line cannot set "${odd}" itself`);
  return signLines(dir, from, notes.map((note) => ({ at, action: 'locked', ...note, nonce: nonce(), members: last.members, root: last.root, files })), {}, [], at);
}

/**
 * What: Prepares a key holder's event step in memory (see recordUnlocked)
 *   and changes nothing in the case.
 * Why: Signing takes seconds. "case rekey" prepares its line before it
 *   locks the original and only writes it once the new case is in place.
 * Security/quality: All checks of the step are here and in openForSigning.
 *   The caller must compare the case with "base" before it writes, under
 *   the lock.
 */
async function prepareRecord(dir: string, keys: CaseKeys, make: EventMaker, options: RecordOptions, env: NodeJS.ProcessEnv): Promise<PreparedRecord | { readonly skipped: string }> {
  const from = await openForSigning(dir, keys, options, env);
  if ('skipped' in from) return from;
  const { snapshot, info, seals } = from.inspected;
  const log = await readLockedLog(dir, info, seals, from.opening, env);
  const inputs = await make(log, { info, opening: from.opening });
  if (inputs.length === 0 || inputs.some((x) => !KEYHOLDER_ACTIONS.has(x.action))) throw new CryptError('broken', 'not a key-holder event');
  const key = activeDevice();
  // A device the case has revoked writes nothing more into it.
  if (key !== undefined && deviceRegister(log.events).devices.get(key.record.deviceId)?.revoked !== undefined) throw new CaseError('bad-device', `${key.record.deviceId} is revoked in this case`);
  const recipients = publicRecipients(snapshot, info);
  if (recipients.length === 0) throw new CryptError('no-key', 'this case has no public recipients');
  const now = options.now ?? new Date();
  const at = formatIsoWithOffset(now, localOffsetMinutes(now));
  const entries: SealEntry[] = [];
  const newFiles: Record<string, Uint8Array> = {};
  const events: CaseEvent[] = [];
  let previous = log.lines[log.lines.length - 1];
  let members: readonly CaseMember[] = log.members;
  for (const input of inputs) {
    const next = await nextCaseLine(previous, members, { ...input, ...(key === undefined ? {} : { device: key.record.deviceId }), nonce: nonce(), at, caseId: info.caseId });
    const event = JSON.parse(next.line) as CaseEvent;
    const name = `${LOG_DIR}/${event.seq}.age`;
    const { cipher, envelope } = await lockFile(name, new TextEncoder().encode(logFileText(next.line, key)), { recipients }, env);
    newFiles[name] = cipher;
    newFiles[envelopeName(name)] = new TextEncoder().encode(`${JSON.stringify(envelope)}\n`);
    entries.push({ at: event.at, action: 'event', eventSha256: sha(next.line), members: event.members, root: event.root });
    previous = next.line;
    members = next.members;
    events.push(event);
  }
  const last = events[events.length - 1] as CaseEvent;
  const previousFiles = [...seals].reverse().find((s) => s.action === 'locked')?.files ?? {};
  entries.push({ at, action: 'locked', reason: 'event', nonce: nonce(), members: last.members, root: last.root, files: { ...previousFiles, ...Object.fromEntries(Object.entries(newFiles).map(([name, data]) => [name, sha(data)])) } });
  return signLines(dir, from, entries, newFiles, events, at);
}

/**
 * What: Adds key-holder events to an encrypted case (see recordUnlocked),
 *   under the case lock.
 * Why: Entry point for hand-over, receipt, roles, the device register,
 *   opening and rekeying.
 * Security/quality: The lock keeps two runs from writing the seal at the
 *   same time; all checks are in recordUnlocked.
 */
export async function recordCaseEvents(dir: string, keys: CaseKeys, make: EventMaker, options: Parameters<typeof recordUnlocked>[3] = {}, env: NodeJS.ProcessEnv = process.env): Promise<RecordResult> {
  return withCaseLock(dir, () => recordUnlocked(dir, keys, make, options, env));
}

/** Options every key-holder event step of the command line takes. */
interface EventOptions {
  readonly lists?: TrustedLists;
  readonly fingerprint?: string;
  readonly now?: Date;
}

/**
 * What: Records a hand-over, receipt or role change in an encrypted case.
 * Why: "case hand-over|receive|role" on an encrypted case; the same rules
 *   as for a plain case (see transferInput), written as a key holder's
 *   signed step.
 * Security/quality: See recordUnlocked; the receipt's hand-over comes from
 *   the decrypted, checked log.
 */
export async function encryptedCaseTransfer(
  dir: string,
  keys: CaseKeys,
  action: Parameters<typeof transferInput>[1],
  options: Parameters<typeof transferInput>[2] & EventOptions,
  env: NodeJS.ProcessEnv = process.env,
): Promise<{ event: CaseEvent; fingerprint: string; seq: number }> {
  const r = await recordCaseEvents(dir, keys, async (log) => [await transferInput(log, action, options)], options, env);
  if ('skipped' in r) throw new CryptError('broken', r.skipped);
  return { event: r.events[0] as CaseEvent, fingerprint: r.fingerprint, seq: r.seq };
}

/**
 * What: Registers or revokes a device in an encrypted case.
 * Why: "case device" on an encrypted case; the case's own signing key
 *   makes the line a key-holder line (no separate signing passphrase).
 * Security/quality: See deviceInput (fingerprint typed back, no double
 *   registration) and recordUnlocked (signed before it is written).
 */
export async function encryptedCaseDevice(
  dir: string,
  keys: CaseKeys,
  action: 'add' | 'revoke',
  options: DeviceOptions & EventOptions,
  env: NodeJS.ProcessEnv = process.env,
): Promise<{ event: CaseEvent; fingerprint?: string; seq: number }> {
  let deviceFp: string | undefined;
  const r = await recordCaseEvents(dir, keys, (log) => {
    const made = deviceInput(log.events, action, options);
    deviceFp = made.fingerprint;
    return [made.input];
  }, options, env);
  if ('skipped' in r) throw new CryptError('broken', r.skipped);
  return { event: r.events[0] as CaseEvent, seq: r.seq, ...(deviceFp === undefined ? {} : { fingerprint: deviceFp }) };
}

/**
 * What: Opens an encrypted case into a plain folder (see openCase) after
 *   recording the opening in the case: "opened-read" (with the place, if
 *   given) and, when key shares were combined, "shares-combined".
 * Why: Reading an encrypted case must leave a trace in its own log, so
 *   everyone who checks the case later sees who opened it and when.
 * Security/quality:
 *   - The event is written first; if it cannot be written (another run
 *     holds the case, the medium is read-only, the case changed), nothing
 *     is opened.
 *   - options.onRecorded is told of the recorded events before the case
 *     is decrypted, so a caller can report them if the opening then fails.
 *   - Where the case cannot take a signed line at all (no signing key, a
 *     signature problem, a signing key that is not anchored, an older
 *     format), the case is still opened, as before, and the reason is
 *     returned so the user is told that no trace was left.
 */
export async function openAndRecord(
  dir: string,
  target: string,
  keys: CaseKeys,
  lists: TrustedLists | undefined,
  options: { readonly fingerprint?: string; readonly location?: string; readonly actor?: string; readonly performerRole?: CaseFields['performerRole']; readonly onRecorded?: (events: readonly CaseEvent[]) => void },
  env: NodeJS.ProcessEnv = process.env,
): Promise<Awaited<ReturnType<typeof openCase>> & { recorded?: readonly CaseEvent[]; notRecorded?: string }> {
  const recorded = await recordCaseEvents(
    dir,
    keys,
    (_log, { info, opening }) => {
      const out: CaseFields[] = [{ action: 'opened-read', ...(options.actor === undefined ? {} : { actor: options.actor }), ...(options.performerRole === undefined ? {} : { performerRole: options.performerRole }), ...(options.location === undefined ? {} : { location: options.location }) }];
      // The case key came from shares only if neither the passphrase nor
      // the case key itself was given.
      const sh = info.encrypted?.shares;
      if (sh?.n !== undefined && keys.passphrase === undefined && (keys.caseKeys ?? []).length === 0 && opening.caseKey !== undefined) out.push({ action: 'shares-combined', shares: { k: sh.k, n: sh.n } });
      return out;
    },
    { ...(lists === undefined ? {} : { lists }), ...(options.fingerprint === undefined ? {} : { fingerprint: options.fingerprint }), optional: true },
    env,
  );
  // The caller learns of the record before decrypting starts, so it can
  // say so if the opening then fails or is stopped.
  if (!('skipped' in recorded)) options.onRecorded?.(recorded.events);
  const opened = await openCase(dir, target, keys, lists, options.fingerprint === undefined ? {} : { fingerprint: options.fingerprint });
  return { ...opened, ...('skipped' in recorded ? { notRecorded: recorded.skipped } : { recorded: recorded.events }) };
}

/**
 * What: Lists the captures added without a key after a given seal line,
 *   with whether each has a time-stamp.
 * Why: Key holders see exactly what they confirm (anyone with write access
 *   can add captures like any capture device).
 * Security/quality: Read-only; event numbers follow the case log.
 */
async function confirmedCaptures(dir: string, seals: readonly SealLine[], after: number): Promise<ConfirmedCapture[]> {
  const out: ConfirmedCapture[] = [];
  let eventNumber = seals.slice(0, after).filter((x) => x.action === 'event').length;
  for (const x of seals.slice(after)) {
    if (x.action !== 'event') continue;
    eventNumber += 1;
    if (x.captureId === undefined) continue;
    const stamped = await stat(join(dir, SEAL_STAMPS, `${eventNumber}.tsr`)).then(() => true, () => false);
    out.push({ captureId: x.captureId, at: x.at, stamped });
  }
  return out;
}

/**
 * What: Gives every file that lacks one an envelope for the symmetric case
 *   key, so the case key alone opens the whole case without any public-key
 *   method; the data files stay as they are.
 * Why: Captures added without a key are sealed only to public recipients
 *   (the case's own one included). Whoever holds the case key can make them
 *   purely symmetric again: the case key is added and the case's own
 *   recipient is taken out of every envelope.
 * Security/quality: The seal must be intact; every file key is checked by
 *   opening its file; a recipient counts as the case's own only if the
 *   case's own key really opens it; envelopes are replaced through a new
 *   file and a rename; the seal gets a "locked" line with the new hashes
 *   and the reason "resealed". Key shares stay sealed to their holders
 *   only; personal recipients stay.
 */
async function resealUnlocked(dir: string, keys: CaseKeys, lists?: TrustedLists, env: NodeJS.ProcessEnv = process.env, fingerprint?: string): Promise<{ resealed: number; confirmed: readonly ConfirmedCapture[] }> {
  // Never on a case whose signature does not hold: that would bless
  // whatever someone changed.
  const { snapshot, seal, info, lines, seals } = await inspectCase(dir, { signature: 'must-hold', format2: true, ...(lists === undefined ? {} : { lists }), ...(fingerprint === undefined ? {} : { fingerprint }) });
  const sig = seal.signature;
  const { opening, own, downgrade } = await resolveKeys(dir, info, keys, undefined, env);
  if (opening.caseKey === undefined) throw new CryptError('no-key', 'reseal needs the case key (passphrase or shares)');
  if (downgrade !== undefined) throw downgradeError(downgrade);
  // A signed case is resealed only with a trusted signing key, and only
  // after captures added without a key were opened and checked.
  const record = sig?.state === 'none' ? undefined : await trustedSigning(dir, info.caseId, snapshot, opening, fingerprint, env);
  if (record !== undefined && (sig?.unsignedCaptures ?? 0) > 0) await verifyByOpening(dir, keys, snapshot, lists);
  const isOwn = async (envelope: Envelope, stanza: Envelope['recipients'][number]): Promise<boolean> =>
    (await fileKeyOf({ schema: envelope.schema, schemaVersion: envelope.schemaVersion, file: envelope.file, recipients: [stanza] }, own, env).catch(() => undefined)) !== undefined;
  const lastLocked = [...seals].reverse().find((x) => x.action === 'locked');
  const files: Record<string, string> = { ...(lastLocked?.files ?? {}) };
  // All new envelopes are made in memory first; files change only once the
  // new state is signed, which keeps the window for a cut-short run small.
  const updates: Array<[string, Uint8Array]> = [];
  for (const name of Object.keys(files).filter((n) => n.startsWith(`${KEYS}/`) && !n.startsWith(`${KEYS}/${SHARES}__`))) {
    const envelope = JSON.parse(await readFile(join(dir, name), 'utf8')) as Envelope;
    const keep: Envelope['recipients'][number][] = [];
    for (const stanza of envelope.recipients) if (!(await isOwn(envelope, stanza))) keep.push(stanza);
    if (envelope.caseKey !== undefined && keep.length === envelope.recipients.length) continue;
    const fileKey = await fileKeyOf(envelope, opening, env);
    if (fileKey === undefined) throw new CryptError('wrong-key', envelope.file);
    // The key must really open its file before the new envelope is written.
    await openWithKey(new Uint8Array(await readFile(join(dir, envelope.file))), fileKey);
    const updated: Envelope = { ...envelope, caseKey: Buffer.from(await lockWithKey(new TextEncoder().encode(fileKey), opening.caseKey, true)).toString('base64'), recipients: keep };
    const data = new TextEncoder().encode(`${JSON.stringify(updated)}\n`);
    updates.push([name, data]);
    files[name] = sha(data);
  }
  if (updates.length === 0) return { resealed: 0, confirmed: [] };
  const last = seals[seals.length - 1] as SealLine;
  const now = new Date();
  const body = { schema: 'print-to-pdf/case-seal' as const, schemaVersion: 1 as const, seq: lines.length + 1, caseId: info.caseId, at: formatIsoWithOffset(now, localOffsetMinutes(now)), action: 'locked' as const, reason: 'resealed' as const, nonce: nonce(), members: last.members, root: last.root, files, prev: sha(lines[lines.length - 1] as string) };
  const after = [...lines, sealLine(body)];
  const confirmed = record === undefined ? [] : await confirmedCaptures(dir, seals, sig?.seq ?? lines.length);
  const write = async (): Promise<void> => {
    const temps: Array<[string, string]> = [];
    for (const [name, data] of updates) {
      const tmp = join(dir, `${name}.${randomUUID()}.tmp`);
      await writeFile(tmp, data, { flag: 'wx', mode: 0o644 });
      temps.push([tmp, join(dir, name)]);
    }
    // The seal is compared before the first rename, so a changed case
    // stops the step while all files are still as they were.
    const nowSeal = linesOf(await readFile(join(dir, SEAL_FILE), 'utf8'));
    if (nowSeal.length !== lines.length || nowSeal.some((l, i) => l !== lines[i])) {
      for (const [tmp] of temps) await rm(tmp, { force: true });
      throw new CryptError('broken', 'the case changed meanwhile; please try again');
    }
    await commitStaged(dir, lines, after, temps.map(([tmp, final], i) => ({ from: relative(dir, tmp).split(sep).join('/'), to: relative(dir, final).split(sep).join('/'), sha256: sha((updates[i] as [string, Uint8Array])[1]) })));
  };
  if (record === undefined) await write();
  else await signedStep(dir, statementOf(info.caseId, snapshot, after, body.at), record.secretKey, write);
  return { resealed: updates.length, confirmed };
}

/** The public state of an encrypted case, with everything a signature or a later line would change. */
interface CaseStateSeen {
  readonly snapshot: Snapshot;
  readonly statements: Awaited<ReturnType<typeof statementHashes>>;
  /** Files the seal does not list, by name, each with its mark (see markOf). */
  readonly unlisted: ReadonlyMap<string, string>;
}

/**
 * What: Reads the state of a case as compared by refuseIfChanged; with
 *   "given", around a public part that was read before.
 * Why: Files of someone else's step can arrive before its seal line does (a
 *   program that syncs folders), so files the seal does not list belong to
 *   the state, too.
 * Security/quality: Fails if a part the signature covers cannot be read. A
 *   seal that cannot be understood lists nothing to compare with; it shows
 *   as changed by itself.
 */
async function seeState(dir: string, given?: Snapshot): Promise<CaseStateSeen> {
  const snapshot = given ?? (await takeSnapshot(dir));
  let files: Readonly<Record<string, string>> | undefined;
  try {
    files = linesOf(snapshot.sealText).map((l) => JSON.parse(l) as SealLine).reverse().find((s) => s.action === 'locked')?.files;
  } catch {
    files = undefined;
  }
  const unlisted = new Map<string, string>();
  for (const name of files === undefined ? [] : await unlistedFiles(dir, files)) {
    const mark = await markOf(join(dir, name));
    if (mark !== undefined) unlisted.set(name, mark);
  }
  return { snapshot, statements: await statementHashes(dir), unlisted };
}

/**
 * What: Tells whether a case is no longer in the state seen before, and
 *   names what is new: seal lines by number and kind, other parts by file
 *   name. Nothing if it is unchanged.
 * Why: Whatever was added to the original while it was being rekeyed (a
 *   capture, a revoked device, a role) would be missing from the new case
 *   without anyone knowing.
 * Security/quality: Compares every byte a statement covers and the stored
 *   statements themselves, not only the number of lines, so another run's
 *   step of the same number shows, too. The kind of a line a key holder
 *   wrote is encrypted; it is read with the opening keys if that works, and
 *   otherwise the line is named without it. A state that cannot be read
 *   counts as changed. A file the seal does not list counts if it is new or
 *   not as it was; one that has gone takes nothing with it. "own" is a step
 *   this run began to write; what it wrote does not count (see withoutOwn).
 */
async function changedSince(dir: string, first: CaseStateSeen, opening: OpeningKeys | undefined, env: NodeJS.ProcessEnv, own?: PreparedRecord): Promise<string | undefined> {
  const seen = await seeState(dir).catch(() => undefined);
  if (seen === undefined) return `${dir} (?)`;
  const { before, now } = own === undefined ? { before: first, now: seen } : withoutOwn(own, first, seen);
  const arrived = [...now.unlisted].filter(([name, mark]) => before.unlisted.get(name) !== mark).map(([name]) => name).sort();
  if (arrived.length === 0 && sameSnapshot(before.snapshot, now.snapshot) && JSON.stringify(before.statements) === JSON.stringify(now.statements)) return undefined;
  const names: string[] = [];
  const old = linesOf(before.snapshot.sealText);
  const lines = linesOf(now.snapshot.sealText);
  if (old.some((l, i) => l !== lines[i])) names.push(SEAL_FILE);
  else if (lines.length > old.length) names.push(...(await newLineNames(dir, now.snapshot, old.length, opening, env)));
  const files = (s: CaseStateSeen): Map<string, string> => new Map([[CASE_FILE, sha(s.snapshot.caseJson)], ...[...recipientHashes(s.snapshot), ...s.snapshot.stamps, ...s.statements].map((f) => [f.file, f.sha256] as const)]);
  const was = files(before);
  const is = files(now);
  for (const name of [...new Set([...was.keys(), ...is.keys()])].sort()) if (was.get(name) !== is.get(name)) names.push(name);
  names.push(...arrived);
  return names.length === 0 ? SEAL_FILE : names.join(', ');
}

/**
 * What: Two states of a case, before and now, made comparable after a step
 *   of this run that failed on the way: its lines, its signature and its
 *   files are the same in both, or in neither.
 * Why: The step may have got into the seal, or left a file it could not
 *   remove. To name that as someone else's change would send the user after
 *   something that is not there.
 * Security/quality: Only what is exactly as the step wrote it is left out:
 *   the lines as a whole at the beginning of the seal, the rest by its hash.
 *   All of it holds random values, so nothing of anyone else's can match.
 *   The step's own signature may also be gone, as it is taken back.
 */
function withoutOwn(own: PreparedRecord, before: CaseStateSeen, now: CaseStateSeen): { readonly before: CaseStateSeen; readonly now: CaseStateSeen } {
  const lines = `${own.after.join('\n')}\n`;
  const file = `${SIGNATURES}/${own.signed.statement.seq}.json`;
  const there = now.statements.find((s) => s.file === file)?.sha256;
  const others = (s: CaseStateSeen): CaseStateSeen['statements'] => (there === undefined || there === sha(statementText(own.signed)) ? s.statements.filter((x) => x.file !== file) : s.statements);
  return {
    before: { ...before, statements: others(before), snapshot: now.snapshot.sealText.startsWith(lines) ? { ...before.snapshot, sealText: lines } : before.snapshot },
    now: { ...now, statements: others(now), unlisted: new Map([...now.unlisted].filter(([name, mark]) => own.files[name] === undefined || sha(own.files[name]) !== mark)) },
  };
}

/**
 * What: Stops if a case is no longer in the state seen before.
 * Why: Asked before the new case appears, when stopping still loses nothing.
 * Security/quality: See changedSince for what is compared.
 */
async function refuseIfChanged(dir: string, before: CaseStateSeen, opening: OpeningKeys | undefined, env: NodeJS.ProcessEnv): Promise<void> {
  const changed = await changedSince(dir, before, opening, env);
  if (changed !== undefined) throw new CryptError('original-changed', changed);
}

/**
 * What: Names the seal lines after the first "known" ones, for example
 *   "seal.jsonl:6 (device-revoked)" or "seal.jsonl:6 (added <capture>)".
 * Why: The user must learn what came in, not only that something did.
 * Security/quality: Only kinds of steps and random capture identifiers, no
 *   content. A "locked" line that merely closes an event is left out.
 *   Nothing here decides anything: a log that cannot be read only leaves
 *   out the kind.
 */
async function newLineNames(dir: string, snapshot: Snapshot, known: number, opening: OpeningKeys | undefined, env: NodeJS.ProcessEnv): Promise<string[]> {
  const parse = (l: string): Partial<SealLine> => {
    try {
      return JSON.parse(l) as Partial<SealLine>;
    } catch {
      return {};
    }
  };
  const seals = linesOf(snapshot.sealText).map(parse);
  const log = opening === undefined ? undefined : await readLockedLog(dir, JSON.parse(new TextDecoder().decode(snapshot.caseJson)) as CaseInfo, seals as SealLine[], opening, env).catch(() => undefined);
  const out: string[] = [];
  let event = seals.slice(0, known).filter((x) => x.action === 'event').length;
  for (const [i, s] of seals.entries()) {
    if (i < known) continue;
    let kind: string | undefined;
    if (s.action === 'event') {
      kind = s.change === undefined ? log?.events[event]?.action : `${s.change} ${s.captureId ?? ''}`.trim();
      event += 1;
    } else if (s.action === 'locked' && (s.reason === 'appended' || s.reason === 'event')) continue;
    else kind = s.reason ?? s.action;
    out.push(`${SEAL_FILE}:${i + 1}${kind === undefined ? '' : ` (${kind})`}`);
  }
  return out;
}

/** Codes with which a system says that a case folder cannot be written to. */
const NOT_WRITABLE = new Set(['EROFS', 'EACCES', 'EPERM', 'ENOSPC', 'EDQUOT']);

/** Why the original case does not say that it was rekeyed. */
export interface NotRecorded {
  /** "no-signing": an older case, or one without a signing key; "read-only": the system does not let the tool write there; "failed": any other reason. */
  readonly why: 'no-signing' | 'read-only' | 'failed';
  readonly detail: string;
}

/**
 * What: Writes an encrypted case anew into another folder, with other
 *   recipients, passphrase or shares; also turns format 1 into format 2.
 * Why: People leave or join, keys get lost or exposed, and older cases
 *   should move to the format without lattice dependence.
 * Security/quality: The case is opened (and fully checked) into a private
 *   temporary folder, encrypted into the target and the temporary folder
 *   removed; the case log, its time-stamps and the case identity stay the
 *   same. The old case is left as it is (deleting it is the user's step),
 *   apart from one signed "rekeyed" line that points to the new case; the
 *   new case gets the matching line pointing back, covered by its first
 *   signature.
 *   - Order: the new case is finished and checked; the original is locked
 *     and compared with the state that was opened; plain shares are written;
 *     the new case appears; the original gets its line; the lock goes.
 *   - Anything new in the original stops it before the new case appears,
 *     and everything is taken back (see placeCase and refuseIfChanged).
 *   - An original that cannot be written to is compared right before
 *     without a lock; the new case then stands and the result names the
 *     reason why there is no line. The same holds if the line cannot be
 *     written for another reason. A lock held by another run stops it.
 *   - Rights and space hold for one account only, and not every program
 *     asks for the lock, so someone else may still write there. The original
 *     is therefore compared once more afterwards, before its line is
 *     written. What came in then is named in the result; the new case
 *     stays, as it is whole and its shares may be in use already.
 *   - Files whose seal line has not arrived yet count as new, too. The line
 *     in the original replaces only files left over from a run cut short
 *     that were there, unchanged, from the start.
 *   Plain text touches the disk while this runs (also removed on Ctrl+C
 *   or a stop signal, but not after a crash or power loss); the guide asks
 *   for disk encryption.
 */
export async function rekeyCase(dir: string, target: string, keys: CaseKeys, wanted: EncryptOptions, lists?: TrustedLists, env: NodeJS.ProcessEnv = process.env, fingerprint?: string, placing: EncryptPlacing = {}): Promise<EncryptResult & { oldRecorded: boolean; notRecorded?: NotRecorded; originalChanged?: string; originalFingerprint?: string }> {
  await refuseIncomplete(dir);
  const next: EncryptOptions = { ...wanted, originals: [...(wanted.originals ?? []), dir] };
  // The choices, the keys of others and the target come first, so nothing
  // of the case is opened for a step that cannot end well.
  await checkEncryptable(target, next, env);
  // The same rule as for signing: a new case (with a fresh signature) is
  // made only from a case whose signature holds and whose captures added
  // without a key were confirmed; otherwise forged lines would be blessed.
  await finishInterrupted(dir);
  const { snapshot, seal, info } = await inspectCase(dir, { signature: 'must-hold', ...(lists === undefined ? {} : { lists }), ...(fingerprint === undefined ? {} : { fingerprint }) });
  const checked = await seeState(dir, snapshot);
  if ((seal.signature?.unsignedCaptures ?? 0) > 0) throw new CryptError('signature', 'unconfirmed');
  // Format 1 never had a signing key; one there was put by someone else.
  if (info.encrypted?.format !== FORMAT_V2 && info.encrypted?.signing !== undefined) throw new CryptError('signing-key-swapped', CASE_FILE);
  let opening: OpeningKeys | undefined;
  if (info.encrypted?.format === FORMAT_V2) {
    const resolved = await resolveKeys(dir, info, keys, undefined, env);
    if (resolved.downgrade !== undefined) throw downgradeError(resolved.downgrade);
    opening = resolved.opening;
    if (seal.signature?.state === 'valid') await trustedSigning(dir, info.caseId, snapshot, opening, fingerprint, env);
  }
  const canRecord = info.encrypted?.format === FORMAT_V2 && seal.signature?.state === 'valid';
  const originalFingerprint = canRecord ? fingerprintOf(info.caseId, info.encrypted?.signing as SigningInfo) : undefined;
  const staging = await mkdtemp(join(tmpdir(), 'ptp-rekey-'));
  const forget = removeOnSignal(staging, (folder, error) => placing.onPlainLeft?.(folder, error, true));
  try {
    const opened = await openCase(dir, join(staging, 'case'), keys, lists, fingerprint === undefined ? {} : { fingerprint });
    if (opened.signatureProblem !== undefined) throw new CryptError('signature', opened.signatureProblem);
    await refuseIfChanged(dir, checked, opening, env);
    // The old case's signature covers every log line it holds; without a
    // valid one nothing vouches for its register lines, and they stop it.
    // Taken before the new line, so nothing written later is vouched for.
    const source = await readCase(join(staging, 'case'));
    const proof = seal.signature?.state === 'valid' ? registerProof(source.info.caseId, source.lines) : undefined;
    // The new case's log records where it came from before it is locked.
    const rekeyed: CaseFields = { action: 'rekeyed', otherCase: { caseId: info.caseId, root: opened.root } };
    await appendToPlainLog(join(staging, 'case'), { ...rekeyed, nonce: nonce() });
    // Rekeying must stay possible whatever the devices did (key holders are
    // never locked out); device findings are counted in the new seal.
    return await encryptChecked(join(staging, 'case'), target, { ...next, acceptDeviceFindings: true }, lists, env, proof, placing, async (built, place) => {
      let notRecorded: NotRecorded | undefined = canRecord ? undefined : { why: 'no-signing', detail: '' };
      const failed = (error: unknown): NotRecorded => {
        const code = (error as NodeJS.ErrnoException).code;
        return { why: code !== undefined && NOT_WRITABLE.has(code) ? 'read-only' : 'failed', detail: code ?? (error as Error).message };
      };
      // Signed before the lock is taken, as signing takes seconds; it is
      // only written if the original is still in the state it was made for.
      // A line that cannot be made never keeps key holders from rekeying.
      const prepared = !canRecord ? undefined : await prepareRecord(dir, keys, () => [rekeyed], { ...(lists === undefined ? {} : { lists }), ...(fingerprint === undefined ? {} : { fingerprint }) }, env).catch((error: unknown) => {
        notRecorded = failed(error);
        return undefined;
      });
      const record = prepared === undefined || 'skipped' in prepared ? undefined : prepared;
      let originalChanged: string | undefined;
      let compared = false;
      let settled = false;
      // Read from the seal itself; lines that came after it do not matter.
      // Once it is settled, a stop signal and the result say the same.
      const noted = (): boolean => {
        if (settled) return notRecorded === undefined;
        try {
          return record !== undefined && readFileSync(join(dir, SEAL_FILE), 'utf8').startsWith(`${record.after.join('\n')}\n`);
        } catch {
          return false;
        }
      };
      const put = async (): Promise<void> => {
        await refuseIfChanged(dir, checked, opening, env);
        await placing.pause?.('place-compared');
        await place(built.beside);
        placing.onPlaced?.(placedOf(built.result), () => ({ noted: noted(), compared, ...(originalChanged === undefined ? {} : { changed: originalChanged }), ...(originalFingerprint === undefined ? {} : { fingerprint: originalFingerprint }) }));
      };
      // Kept the moment it is known, so a stop signal finds it.
      const compareAgain = async (own?: PreparedRecord): Promise<void> => {
        compared = false;
        originalChanged ??= await changedSince(dir, checked, opening, env, own).catch(() => `${dir} (?)`);
        compared = true;
      };
      let locked = false;
      try {
        await withCaseLock(dir, async () => {
          locked = true;
          await placing.pause?.('place-locked');
          await put();
          // From here on the new case stands, whatever happens to the line.
          try {
            await placing.pause?.('place-done');
            // The lock binds only those who ask for it: compared once more.
            await compareAgain();
            if (originalChanged !== undefined || (record !== undefined && !sameSnapshot(record.base, checked.snapshot))) throw new CryptError('state-changed', originalChanged ?? SEAL_FILE);
            if (record !== undefined) await writeRecord(dir, record);
          } catch (error) {
            // It may have failed only after the line got into the seal.
            if (!noted()) notRecorded ??= failed(error);
            settled = true;
            await compareAgain(record);
          }
          if (notRecorded === undefined) await placing.pause?.('place-noted');
        });
      } catch (error) {
        // Only if the lock file itself could not be made. This account cannot
        // write there, but others may: compared right before and after.
        if (locked || !NOT_WRITABLE.has((error as NodeJS.ErrnoException).code ?? '')) throw error;
        await put();
        await placing.pause?.('place-done');
        await compareAgain();
        if (canRecord) notRecorded = failed(error);
      }
      return { ...built.result, oldRecorded: notRecorded === undefined, ...(notRecorded === undefined ? {} : { notRecorded }), ...(originalChanged === undefined ? {} : { originalChanged }), ...(originalFingerprint === undefined ? {} : { originalFingerprint }) };
    });
  } finally {
    await removePlain(staging, forget, placing.onPlainLeft);
  }
}

/**
 * What: Overwrites every file below a path with random bytes (in place,
 *   then flushed to disk) and removes it.
 * Why: Makes old key bytes harder to recover on disks that write in place.
 * Security/quality: Best effort only. Copy-on-write file systems (APFS,
 *   Btrfs, ZFS), SSDs, snapshots and backups keep old blocks; the guide
 *   says that only removing every copy counts. Folders are walked, links
 *   are removed without being followed.
 */
async function shred(path: string): Promise<void> {
  const info = await lstat(path).catch(() => undefined);
  if (info === undefined) return;
  if (info.isDirectory()) {
    for (const n of await readdir(path)) await shred(join(path, n));
  } else if (info.isFile() && info.size > 0) {
    const handle = await open(path, 'r+');
    try {
      await handle.write(randomBytes(info.size), 0, info.size, 0);
      await handle.sync();
    } finally {
      await handle.close();
    }
  }
  await rm(path, { recursive: true, force: true });
}

/**
 * What: Destroys an encrypted case (format 2) by destroying its keys: every
 *   key envelope, the case key's passphrase file, the case's own key and the
 *   sealed key shares. The encrypted data and the seal stay.
 * Why: In format 2 each file key exists only in its envelopes; without them
 *   no key anyone still holds (personal keys, passphrase, paper shares)
 *   opens anything. The seal then shows, without any key, that the case
 *   existed, when it was destroyed, and that nothing changed afterwards.
 * Security/quality:
 *   - Proof of authority before anything is touched: k key shares where the
 *     case has shares (variants A and B), otherwise a key; either way the
 *     key must really open this case's log envelope, so self-made shares
 *     fail. The user must also repeat the case identifier.
 *   - Plain working folders left by failed captures stop the destruction,
 *     so no readable capture survives it unnoticed.
 *   - The "destroyed" seal line is written first (atomic rename, refused if
 *     the seal changed meanwhile), then the keys are shredded. If this is
 *     cut short, the seal check reports an unfinished destruction and a
 *     second run finishes it.
 *   - The reason (note) is public: it stays readable without a key.
 */
async function destroyUnlocked(
  dir: string,
  keys: CaseKeys,
  options: { readonly confirm: string; readonly note?: string; readonly stamp?: (line: Uint8Array) => Promise<{ readonly response: Uint8Array; readonly genTime: Date } | undefined>; readonly lists?: TrustedLists; readonly fingerprint?: string; readonly forceUnsigned?: boolean },
  env: NodeJS.ProcessEnv = process.env,
): Promise<{ destroyed: number; seq: number; resumed?: true; stampedAt?: Date; stampFailed?: true; unsigned?: string }> {
  const info = JSON.parse(await readFile(join(dir, CASE_FILE), 'utf8')) as CaseInfo;
  if (info.encrypted === undefined) throw new CryptError('not-encrypted', dir);
  if (info.encrypted.format !== FORMAT_V2) throw new CryptError('old-format', dir);
  if (options.confirm !== info.caseId) throw new CryptError('not-confirmed', info.caseId);
  const snapshot = await takeSnapshot(dir).catch(() => undefined);
  const seal = await checkSeal(dir, options.lists, options.fingerprint, snapshot);
  const text = snapshot?.sealText ?? (await readFile(join(dir, SEAL_FILE), 'utf8'));
  const lines = linesOf(text);
  let seq = lines.length;
  let doomed: string[];
  let resumed = false;
  let stampGot: { readonly response: Uint8Array; readonly genTime: Date } | undefined;
  let stampFailed = false;
  let unsigned: string | undefined;
  if (seal.destroyed?.unfinished === true) {
    // Finishing an earlier, cut-short destruction: the authority was proven
    // then and the line is written; only leftovers remain to be removed.
    // In a signed case the line must be signed: an unsigned destruction
    // line may have been written by anyone and is never finished.
    if (seal.signature?.state === 'invalid' && options.forceUnsigned !== true) throw new CryptError('signature', seal.signature.problem ?? 'unsigned-line');
    resumed = true;
    doomed = await leftovers(dir);
  } else {
    if (seal.destroyed !== undefined) throw new CryptError('destroyed', seal.destroyed.at);
    // Another case (wrong fingerprint) is never destroyed. Other signature
    // problems stop the destruction unless the user asks for an unsigned
    // emergency destruction (see below).
    if (seal.structuralOk !== true || snapshot === undefined) throw new CryptError('broken', seal.problem ?? 'seal');
    if (seal.signature?.problem === 'fingerprint-mismatch' || seal.signature?.problem === 'no-signing') throw new CryptError('signature', seal.signature.problem);
    const work = (await leftovers(dir)).filter((n) => n.startsWith('.work-'));
    if (work.length > 0) throw new CryptError('work-left', work.join(', '));
    // With shares: k of them (plain files or sealed to the holders who pass
    // their own key files); the case key must come from them, and only the
    // case key is used to prove it, never a personal key alone.
    // Keys and the downgrade check use the same case.json bytes as the seal
    // check above (the snapshot), never a separate read.
    const snapInfo = JSON.parse(new TextDecoder().decode(snapshot.caseJson)) as CaseInfo;
    let opening: OpeningKeys;
    let downgrade: 'no-signing' | 'signing-key-swapped' | undefined;
    if (info.encrypted.shares !== undefined) {
      const fromShares = await resolveKeys(dir, snapInfo, { shares: keys.shares ?? [], identities: keys.identities ?? [], mceSecretKeys: keys.mceSecretKeys ?? [] }, undefined, env);
      if (fromShares.opening.caseKey === undefined) throw new CryptError('needs-shares', String(info.encrypted.shares.k));
      opening = { caseKey: fromShares.opening.caseKey };
      downgrade = fromShares.downgrade;
    } else {
      const resolved = await resolveKeys(dir, snapInfo, keys, undefined, env);
      opening = resolved.opening;
      downgrade = resolved.downgrade;
    }
    const envelope = JSON.parse(await readFile(join(dir, envelopeName(LOG_AGE)), 'utf8')) as Envelope;
    const fileKey = await fileKeyOf(envelope, opening, env).catch((error: unknown) => {
      if (error instanceof KeyError && error.reason === 'no-mceliece') throw error;
      return undefined;
    });
    if (fileKey === undefined) throw new CryptError('wrong-key', dir);
    // A signed case is destroyed with a trusted signing key, and only when
    // its signature holds: otherwise the destruction would sign whatever
    // someone changed. In an emergency the user may destroy anyway, unsigned
    // (--force-unsigned); such a destruction cannot be told apart from a
    // forged one later, and the tool says so. A key that is merely not
    // anchored (no fingerprint given) is never a reason to go unsigned.
    let signingSecret: string | undefined;
    if (seal.signature?.state !== 'none' || downgrade !== undefined) {
      let why: string | undefined = downgrade ?? seal.signature?.problem;
      if (why === undefined) {
        try {
          signingSecret = (await trustedSigning(dir, info.caseId, snapshot, opening, options.fingerprint, env)).secretKey;
        } catch (error) {
          if (error instanceof CryptError && error.reason === 'not-anchored') throw error;
          why = error instanceof CryptError ? error.reason : 'signing key';
        }
      }
      if (why !== undefined) {
        if (options.forceUnsigned !== true) throw new CryptError('signature', why);
        unsigned = why;
      }
    }
    const seals = lines.map((l) => JSON.parse(l) as SealLine);
    const lastLocked = [...seals].reverse().find((x) => x.action === 'locked');
    const files: Record<string, string> = {};
    const named = new Set<string>();
    for (const [name, hash] of Object.entries(lastLocked?.files ?? {})) {
      if (isKeyFile(name)) named.add(name);
      else files[name] = hash;
    }
    for (const folder of KEY_FOLDERS) for (const n of await readdir(join(dir, folder)).catch(() => [] as string[])) named.add(`${folder}/${n}`);
    doomed = [...named].sort();
    const last = seals[seals.length - 1] as SealLine;
    const now = new Date();
    const note = options.note?.trim().slice(0, 500);
    seq = lines.length + 1;
    const line = sealLine({
      schema: 'print-to-pdf/case-seal' as const,
      schemaVersion: 1 as const,
      seq,
      caseId: info.caseId,
      at: formatIsoWithOffset(now, localOffsetMinutes(now)),
      action: 'destroyed' as const,
      members: last.members,
      root: last.root,
      files,
      destroyed: doomed,
      ...(note === undefined || note === '' ? {} : { note }),
      nonce: nonce(),
      prev: sha(lines[lines.length - 1] as string),
    });
    // The time-stamp over the line is fetched first, so the signature can
    // cover it; then the signature (before the signing key is destroyed
    // with the others); then the line; then the stamp file; then the keys.
    if (options.stamp !== undefined) {
      const got = await options.stamp(new TextEncoder().encode(line)).catch(() => undefined);
      if (got === undefined) stampFailed = true;
      else stampGot = got;
    }
    const stampEntry = stampGot === undefined ? [] : [{ file: `${SEAL_STAMPS}/seal-${seq}.tsr`, sha256: sha(stampGot.response) }];
    const putLine = async (): Promise<void> => {
      const tmp = join(dir, `${SEAL_FILE}.${randomUUID()}.tmp`);
      await writeFile(tmp, `${[...lines, line].join('\n')}\n`, { flag: 'wx', mode: 0o644 });
      // Refuse if another run (for example a keyless capture) changed the
      // seal since it was read; nothing has been destroyed yet.
      if ((await readFile(join(dir, SEAL_FILE), 'utf8')) !== text) {
        await rm(tmp, { force: true });
        throw new CryptError('broken', 'the case changed meanwhile; please try again');
      }
      await rename(tmp, join(dir, SEAL_FILE));
    };
    if (signingSecret === undefined) await putLine();
    else await signedStep(dir, statementOf(info.caseId, snapshot, [...lines, line], formatIsoWithOffset(now, localOffsetMinutes(now)), [...snapshot.stamps, ...stampEntry].sort((x, y) => (x.file < y.file ? -1 : 1))), signingSecret, putLine);
    lines.push(line);
    if (stampGot !== undefined) {
      // Its hash is signed, so a file planted under that name is replaced.
      await mkdir(join(dir, SEAL_STAMPS), { recursive: true });
      const stampTmp = join(dir, SEAL_STAMPS, `seal-${seq}.tsr.${randomUUID()}.tmp`);
      await writeFile(stampTmp, stampGot.response, { flag: 'wx', mode: 0o644 });
      await rename(stampTmp, join(dir, SEAL_STAMPS, `seal-${seq}.tsr`));
    }
  }
  for (const folder of KEY_FOLDERS) await shred(join(dir, folder));
  for (const n of await readdir(dir)) if (n.startsWith('.work-')) await shred(join(dir, n));
  return { destroyed: doomed.length, seq, ...(resumed ? { resumed: true as const } : {}), ...(stampGot === undefined ? {} : { stampedAt: stampGot.genTime }), ...(stampFailed ? { stampFailed: true as const } : {}), ...(unsigned === undefined ? {} : { unsigned }) };
}

/** Adds one capture without a key (see appendUnlocked), under the case lock. */
export async function appendToEncryptedCase(...args: Parameters<typeof appendUnlocked>): ReturnType<typeof appendUnlocked> {
  return withCaseLock(args[0], () => appendUnlocked(...args));
}

/** Reseals with the case key (see resealUnlocked), under the case lock. */
export async function resealCase(...args: Parameters<typeof resealUnlocked>): ReturnType<typeof resealUnlocked> {
  return withCaseLock(args[0], () => resealUnlocked(...args));
}

/** Destroys the keys of a case (see destroyUnlocked), under the case lock. */
export async function destroyCase(...args: Parameters<typeof destroyUnlocked>): ReturnType<typeof destroyUnlocked> {
  return withCaseLock(args[0], () => destroyUnlocked(...args));
}

/**
 * What: Confirms the current public state of an encrypted case with a new
 *   signature; gives older cases (made before signatures existed) one.
 * Why: Captures added without a key cannot be signed by the device that
 *   made them. A key holder confirms them later, and older cases get the
 *   same protection.
 * Security/quality:
 *   - Only with a trusted signing key (see trustedSigning) and only after
 *     every capture added without a key was opened and checked; a signature
 *     problem that is not repairable (another fingerprint, a swapped key,
 *     changed recipients or case.json) is refused.
 *   - Upgrading needs the case key, and the new key is sealed to the case
 *     key only, never to recipients read from the unprotected folder. Any
 *     trace of an earlier signing key (signatures, a listed key file, a
 *     "signing-key" line) means case.json was changed: refused.
 *   - The new signature is written before the new seal line, so a step cut
 *     short never leaves an unsigned line.
 *   - Returns the fingerprint and, for an upgrade, the recipient list the
 *     new signature covers, so the key holder can compare both.
 */
async function signUnlocked(
  dir: string,
  keys: CaseKeys,
  lists?: TrustedLists,
  env: NodeJS.ProcessEnv = process.env,
  fingerprint?: string,
  addSigningKey = false,
): Promise<{ fingerprint: string; seq: number; newKey: boolean; confirmed: readonly ConfirmedCapture[]; recipients: readonly string[] }> {
  // The signature rule is applied below: a case without a signing key may
  // get one (upgrade); any other problem stops the step.
  const { snapshot, seal, info, lines, seals } = await inspectCase(dir, { signature: 'may-fail', format2: true, ...(lists === undefined ? {} : { lists }), ...(fingerprint === undefined ? {} : { fingerprint }) });
  const sig = seal.signature;
  const { opening, downgrade } = await resolveKeys(dir, info, keys, undefined, env);
  if (downgrade !== undefined) throw downgradeError(downgrade);
  const logEnvelope = JSON.parse(await readFile(join(dir, envelopeName(LOG_AGE)), 'utf8')) as Envelope;
  if ((await fileKeyOf(logEnvelope, opening, env).catch(() => undefined)) === undefined) throw new CryptError('wrong-key', dir);
  const last = seals[seals.length - 1] as SealLine;
  const lastFiles = [...seals].reverse().find((x) => x.action === 'locked')?.files ?? {};
  const now = new Date();
  const at = formatIsoWithOffset(now, localOffsetMinutes(now));
  const recipientNames = [...snapshot.recipients.keys()].sort();
  // A case whose only sign of an earlier key is a statement file may still
  // be given one: a run cut short while adding a key leaves such a file.
  // The case's own key record below decides then.
  const upgradeable = sig?.state === 'none' || (sig?.problem === 'signing-removed' && sealSigningTrace(lines) === undefined);
  if (!upgradeable) {
    // Only a case whose signature holds is signed again; nothing is
    // "repaired", as that would bless what someone else changed.
    if (sig?.problem !== undefined) throw new CryptError('signature', sig.problem);
    const record = await trustedSigning(dir, info.caseId, snapshot, opening, fingerprint, env);
    const fp = fingerprintOf(info.caseId, info.encrypted?.signing as SigningInfo);
    const tail = await confirmedCaptures(dir, seals, sig?.seq ?? lines.length);
    if (tail.length === 0) return { fingerprint: fp, seq: lines.length, newKey: false, confirmed: [], recipients: recipientNames };
    await verifyByOpening(dir, keys, snapshot, lists);
    // The confirmation is a seal line of its own, so removing its signature
    // later is noticed (the line is not one a capture without a key writes).
    const body = { schema: 'print-to-pdf/case-seal' as const, schemaVersion: 1 as const, seq: lines.length + 1, caseId: info.caseId, at, action: 'locked' as const, reason: 'confirmed' as const, nonce: nonce(), members: last.members, root: last.root, files: lastFiles, prev: sha(lines[lines.length - 1] as string) };
    const after = [...lines, sealLine(body)];
    await signedStep(dir, statementOf(info.caseId, snapshot, after, at), record.secretKey, () => replaceSeal(dir, lines, after));
    return { fingerprint: fp, seq: after.length, newKey: false, confirmed: tail, recipients: recipientNames };
  }
  // Upgrade of a case made before signatures existed: only on request, only
  // with the case key, and only if the case's own key (wrapped with the case
  // key, so nobody else can change it) names no signing key.
  if (!addSigningKey) throw new CryptError('not-anchored', 'this case has no signing key; to add one, run case sign with --add-signing-key');
  if (opening.caseKey === undefined) throw new CryptError('no-key', 'adding a signature to an older case needs the case key (passphrase or shares); otherwise use case rekey');
  const wrappedOwn = await readFile(join(dir, CASE_RECIPIENT)).catch(() => undefined);
  if (wrappedOwn === undefined) throw new CryptError('state-changed', CASE_RECIPIENT);
  const ownRecord = ownKeyOf(new TextDecoder().decode(await openWithKey(new Uint8Array(wrappedOwn), opening.caseKey).catch(() => {
    throw new CryptError('wrong-key', 'case key');
  })));
  if (ownRecord.signingPublicKey !== undefined) throw new CryptError('state-changed', 'signing key removed from case.json');
  // The own key above is the real guard; a seal line only a signed case
  // writes also means a key existed (see sealSigningTrace). Signature
  // files alone prove nothing (they may be left over from a run cut short).
  if (sealSigningTrace(lines) !== undefined) throw new CryptError('state-changed', 'signing key removed from case.json');
  await verifyByOpening(dir, keys, snapshot, lists);
  const made = newSigningKey();
  const signing: SigningInfo = { alg: SIGNING_ALG, publicKey: made.publicKey };
  const updated = { ...info, encrypted: { ...info.encrypted, signing } };
  const caseJson = new TextEncoder().encode(`${JSON.stringify(updated, null, 2)}\n`);
  const record: SigningSecret = { schema: 'print-to-pdf/case-signing-key', schemaVersion: 1, caseId: info.caseId, publicKey: made.publicKey, secretKey: made.secretKey, recipients: recipientHashes(snapshot), caseJsonSha256: sha(caseJson) };
  const { cipher, envelope } = await lockFile(SIGNING_AGE, new TextEncoder().encode(JSON.stringify(record)), { caseKey: opening.caseKey, recipients: [] }, env);
  const envelopeText = new TextEncoder().encode(`${JSON.stringify(envelope)}\n`);
  const ownText = await lockWithKey(new TextEncoder().encode(JSON.stringify({ schema: OWN_KEY_SCHEMA, secret: ownRecord.secret, signingPublicKey: made.publicKey })), opening.caseKey, true);
  await mkdir(join(dir, 'casekey'), { recursive: true });
  const staged: Array<[string, string]> = [];
  const stagedSha: string[] = [];
  for (const [name, data] of [[SIGNING_AGE, cipher], [envelopeName(SIGNING_AGE), envelopeText], [CASE_RECIPIENT, ownText], [CASE_FILE, caseJson]] as const) {
    const tmp = join(dir, `${name}.${randomUUID()}.tmp`);
    await writeFile(tmp, data, { flag: 'wx', mode: 0o644 });
    staged.push([tmp, join(dir, name)]);
    stagedSha.push(sha(data));
  }
  const files = { ...lastFiles, [SIGNING_AGE]: sha(cipher), [envelopeName(SIGNING_AGE)]: sha(envelopeText), [CASE_RECIPIENT]: sha(ownText) };
  const body = { schema: 'print-to-pdf/case-seal' as const, schemaVersion: 1 as const, seq: lines.length + 1, caseId: info.caseId, at, action: 'locked' as const, reason: 'signing-key' as const, nonce: nonce(), members: last.members, root: last.root, files, prev: sha(lines[lines.length - 1] as string) };
  const after = [...lines, sealLine(body)];
  await signedStep(dir, statementOf(info.caseId, { ...snapshot, caseJson }, after, at), made.secretKey, async () => {
    // Compared before the first rename, so a changed case stops the step
    // while every file is still as it was.
    const nowSeal = linesOf(await readFile(join(dir, SEAL_FILE), 'utf8'));
    if (nowSeal.length !== lines.length || nowSeal.some((l, i) => l !== lines[i])) {
      for (const [tmp] of staged) await rm(tmp, { force: true });
      throw new CryptError('broken', 'the case changed meanwhile; please try again');
    }
    await commitStaged(dir, lines, after, staged.map(([tmp, final], i) => ({ from: relative(dir, tmp).split(sep).join('/'), to: relative(dir, final).split(sep).join('/'), sha256: stagedSha[i] as string })));
  });
  return { fingerprint: fingerprintOf(info.caseId, signing), seq: after.length, newKey: true, confirmed: [], recipients: recipientNames };
}

/** Signs the current state (see signUnlocked), under the case lock. */
export async function signCase(...args: Parameters<typeof signUnlocked>): ReturnType<typeof signUnlocked> {
  return withCaseLock(args[0], () => signUnlocked(...args));
}
