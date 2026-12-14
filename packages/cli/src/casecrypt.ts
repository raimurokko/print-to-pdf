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
 */
import { execFile } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { chmod, cp, lstat, mkdir, mkdtemp, open, readdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { Decrypter, identityToRecipient } from 'age-encryption';
import { combine, split } from 'shamir-secret-sharing';
import { buildZip, CASE_FILE, CASE_LOG_FILE, CASE_STAMP_FOLDER, caseRoot, checkCaseLog, formatIsoWithOffset, isBundleFolderName, localOffsetMinutes, MANIFEST_NAME, nextCaseLineAfter, type CaseEvent, type CaseMember } from '@print-to-pdf/core';
import { checkCase, readCase } from './case.ts';
import { fileKeyOf, joinKeys, KeyError, lockFile, lockWithKey, makeKey, newKey, openWithKey, parseRecipient, parseSecret, publicFileOf, recipientId, type Envelope, type OpeningKeys, type PublicRecipient } from './casekeys.ts';
import { removeOnSignal } from './cleanup.ts';
import { checkSignatures, continuesPin, fingerprintOf, newSigningKey, normaliseFingerprint, pinAt, publicKeyOfSecret, recipientHashes, sameSnapshot, SIGNATURES, STAMP_NAME, signState, SIGNING_ALG, stampHashes, statementOf, takeSnapshot, type Pin, type SignatureCheck, type SigningInfo, type SigningSecret, type Snapshot } from './casesign.ts';
import { verifyTimeStamp } from './timestamp.ts';
import type { TrustedLists } from './trustedlist.ts';
import { openZip } from './zip.ts';

/** Names inside an encrypted case. */
export const SEAL_FILE = 'seal.jsonl';
export const SEAL_STAMPS = 'seal-stamps';
const LOG_AGE = 'log.age';
/** Content type of the case's own key since signatures exist. */
const OWN_KEY_SCHEMA = 'print-to-pdf/case-own-key';
/** The case's secret signing key, encrypted like the case. */
const SIGNING_AGE = 'casekey/signing.age';
const INFO_AGE = 'info.age';
const LOG_DIR = 'log';
const PASS_AGE = 'passphrase.age';
const ITEMS = 'items';
const SHARES = 'shares';
const KEYS = 'keys';
const RECIPIENTS = 'recipients';
const CASEKEY_PASS = 'casekey/passphrase.age';
const CASE_RECIPIENT = 'casekey/case-recipient.age';
/** Format name of encrypted cases with symmetric data and key envelopes. */
export const FORMAT_V2 = 'print-to-pdf/case-v2';

/** Smallest passphrase length accepted (a floor only; the guide advises six or more random words). */
export const MIN_PASSPHRASE = 20;

/** Why an encryption step failed; messages name files or kinds, never secrets. */
export class CryptError extends Error {
  readonly reason: 'bad-recipient' | 'weak-passphrase' | 'no-key' | 'wrong-key' | 'bad-share' | 'not-encrypted' | 'exists' | 'broken' | 'age-program' | 'destroyed' | 'not-confirmed' | 'old-format' | 'needs-shares' | 'work-left' | 'not-anchored' | 'signing-key-swapped' | 'state-changed' | 'signature' | 'pin-store';
  constructor(reason: CryptError['reason'], message: string) {
    super(message);
    this.name = 'CryptError';
    this.reason = reason;
  }
}

/** SHA-256 as hex. */
const sha = (data: Uint8Array | string): string => createHash('sha256').update(data).digest('hex');

/**
 * What: Checks a recipient string and names its kind.
 * Why: Only post-quantum recipients may be used (see module comment).
 * Security/quality: Prefix and character set are checked; anything else,
 *   including older "age1…" X25519 and "age1tag1…" keys, is refused.
 */
export function recipientKind(recipient: string): 'pq' | 'tagpq' {
  const r = recipient.trim();
  if (/^age1pq1[0-9a-z]{100,4000}$/u.test(r)) return 'pq';
  if (/^age1tagpq1[0-9a-z]{50,4000}$/u.test(r)) return 'tagpq';
  throw new CryptError('bad-recipient', r.slice(0, 12));
}

/** One line of the public seal. */
export interface SealLine {
  readonly schema: 'print-to-pdf/case-seal';
  readonly schemaVersion: 1;
  readonly seq: number;
  readonly caseId: string;
  /** Time of the case event (as in the locked log). */
  readonly at: string;
  readonly action: 'event' | 'locked' | 'destroyed';
  /** For "event": SHA-256 of the exact log line, which its time-stamp covers. */
  readonly eventSha256?: string;
  /**
   * For "event" lines that add or remove a capture: its identifier and
   * manifest hash, i.e. its Merkle leaf. With these the root can be
   * recomputed and new captures appended without any key. Whoever holds a
   * capture can therefore see whether it is in this case.
   */
  readonly change?: 'added' | 'removed';
  readonly captureId?: string;
  readonly manifestSha256?: string;
  readonly members: number;
  readonly root: string;
  /** For "locked": hashes of every encrypted file. */
  readonly files?: Readonly<Record<string, string>>;
  /** For "locked": why the files changed (absent when the case was first locked). */
  readonly reason?: 'appended' | 'resealed' | 'signing-key' | 'confirmed';
  /** For "destroyed": the key files that were destroyed (the files listed stay). */
  readonly destroyed?: readonly string[];
  /** For "destroyed": the reason the user gave. */
  readonly note?: string;
  /** Random value on lines a key holder writes (see nonce). */
  readonly nonce?: string;
  readonly prev: string | null;
  readonly sha256: string;
}

/** Adds the own hash to a seal line body. */
function sealLine(body: Omit<SealLine, 'sha256'>): string {
  return JSON.stringify({ ...body, sha256: sha(JSON.stringify(body)) });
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

/** Ways to open an encrypted case. */
export interface CaseKeys {
  /** Post-quantum identities ("AGE-SECRET-KEY-PQ-1…"). */
  readonly identities?: readonly string[];
  readonly passphrase?: string;
  /** Plain key shares (JSON text as written by the holders). */
  readonly shares?: readonly string[];
  /** Identity files for the age program (hardware plugins). */
  readonly ageIdentityFiles?: readonly string[];
  /** Classic McEliece secret keys (format 2). */
  readonly mceSecretKeys?: readonly Uint8Array[];
  /** The symmetric case key itself (\"ptp-ck1-…\", format 2). */
  readonly caseKeys?: readonly string[];
}

/** One key share as handed to its holder (inside an age file to them). */
interface Share {
  readonly schema: 'print-to-pdf/case-key-share';
  readonly schemaVersion: 1;
  readonly caseId: string;
  readonly variant: 'A' | 'B';
  readonly k: number;
  readonly n: number;
  readonly index: number;
  /** SHA-256 of the shared recipient, so shares of other keys are refused. */
  readonly sharedRecipientSha256: string;
  readonly share: string;
}

/** Options for encrypting a case (format 2). */
export interface EncryptOptions {
  /** Public recipients: age post-quantum, Classic McEliece, or both together. */
  readonly recipients: readonly PublicRecipient[];
  /** Passphrase that protects the symmetric case key. */
  readonly passphrase?: string;
  /**
   * k of n shares of the symmetric case key: handed to holders sealed to
   * their own public recipients and/or written as plain share files into a
   * folder, to be passed on outside any public-key method (paper, stick).
   */
  readonly shares?: { readonly k: number; readonly holders: readonly PublicRecipient[]; readonly plainCount?: number; readonly plainOut?: string; readonly variant: 'A' | 'B' };
}

/** One share of the case key. */
interface CaseKeyShare {
  readonly schema: 'print-to-pdf/case-key-share';
  readonly schemaVersion: 2;
  readonly caseId: string;
  readonly variant: 'A' | 'B';
  readonly k: number;
  readonly n: number;
  readonly index: number;
  /** SHA-256 of the case key, so shares of other keys are refused. */
  readonly caseKeySha256: string;
  readonly share: string;
}

/** File name of the envelope of a locked file. */
const envelopeName = (name: string): string => `${KEYS}/${name.replace(/\//gu, '__')}.json`;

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
 */
export async function encryptCase(plain: string, target: string, options: EncryptOptions, lists?: TrustedLists, env: NodeJS.ProcessEnv = process.env): Promise<{ caseId: string; members: number; root: string; files: number; plainShares?: readonly string[]; caseRecipientKind?: PublicRecipient['kind']; fingerprint: string }> {
  if (options.passphrase !== undefined && options.passphrase.length < MIN_PASSPHRASE) throw new CryptError('weak-passphrase', String(MIN_PASSPHRASE));
  const sh = options.shares;
  const n = sh === undefined ? 0 : sh.holders.length + (sh.plainCount ?? 0);
  if (sh !== undefined && (!Number.isInteger(sh.k) || sh.k < 2 || sh.k > n || n > 255 || ((sh.plainCount ?? 0) > 0 && sh.plainOut === undefined))) throw new CryptError('bad-share', `${sh.k}/${n}`);
  if (sh?.variant === 'B' ? options.recipients.length > 0 || options.passphrase !== undefined : options.recipients.length === 0 && options.passphrase === undefined && sh === undefined) {
    throw new CryptError('no-key', sh?.variant === 'B' ? 'variant B allows no personal keys' : 'no way to open');
  }
  const check = await checkCase(plain, lists);
  if (!check.ok) throw new CryptError('broken', check.problem ?? 'case check failed');
  const state = await readCase(plain);
  await mkdir(target, { recursive: true });
  if ((await readdir(target)).some((x) => !x.startsWith('.'))) throw new CryptError('exists', target);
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
  await put(INFO_AGE, new Uint8Array(await readFile(join(plain, CASE_FILE))));
  await put(LOG_AGE, new Uint8Array(await readFile(join(plain, CASE_LOG_FILE))));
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
  const plainShares: string[] = [];
  if (sh !== undefined && caseKey !== undefined) {
    const parts = await split(new TextEncoder().encode(caseKey), n, sh.k);
    const shareOf = (i: number): CaseKeyShare => ({ schema: 'print-to-pdf/case-key-share', schemaVersion: 2, caseId: state.info.caseId, variant: sh.variant, k: sh.k, n, index: i + 1, caseKeySha256: sha(caseKey), share: Buffer.from(parts[i] as Uint8Array).toString('base64') });
    for (const [i, holder] of sh.holders.entries()) {
      const { cipher, envelope } = await lockFile(`${SHARES}/${i + 1}.age`, new TextEncoder().encode(JSON.stringify(shareOf(i))), { recipients: [holder] }, env);
      written[`${SHARES}/${i + 1}.age`] = cipher;
      written[envelopeName(`${SHARES}/${i + 1}.age`)] = new TextEncoder().encode(`${JSON.stringify(envelope)}\n`);
    }
    if ((sh.plainCount ?? 0) > 0 && sh.plainOut !== undefined) {
      // The folder is made private even if it existed before.
      await mkdir(sh.plainOut, { recursive: true, mode: 0o700 });
      await chmod(sh.plainOut, 0o700);
      for (let i = sh.holders.length; i < n; i += 1) {
        const file = join(sh.plainOut, `${state.info.caseId}-share-${i + 1}-of-${n}.json`);
        await writeFile(file, `${JSON.stringify(shareOf(i))}\n`, { flag: 'wx', mode: 0o600 });
        plainShares.push(file);
      }
    }
  }
  for (const [name, data] of Object.entries(written)) {
    await mkdir(join(target, name, '..'), { recursive: true });
    await writeFile(join(target, name), data, { flag: 'wx', mode: 0o644 });
  }
  const stampNames = await readdir(join(plain, CASE_STAMP_FOLDER)).catch(() => [] as string[]);
  if (stampNames.length > 0) await cp(join(plain, CASE_STAMP_FOLDER), join(target, SEAL_STAMPS), { recursive: true, errorOnExist: true, force: false });
  const lines: string[] = [];
  const add = (body: Omit<SealLine, 'sha256' | 'prev' | 'seq'>): void => {
    const prev = lines.length === 0 ? null : sha(lines[lines.length - 1] as string);
    lines.push(sealLine({ ...body, seq: lines.length + 1, prev } as Omit<SealLine, 'sha256'>));
  };
  for (const [i, e] of state.events.entries()) {
    const change = e.action === 'added' || e.action === 'removed' ? { change: e.action, captureId: e.captureId as string, manifestSha256: e.manifestSha256 as string } : {};
    add({ schema: 'print-to-pdf/case-seal', schemaVersion: 1, caseId: e.caseId, at: e.at, action: 'event', eventSha256: sha(state.lines[i] as string), ...change, members: e.members, root: e.root });
  }
  const last = state.events[state.events.length - 1] as CaseEvent;
  const allFiles: Record<string, string> = {};
  for (const [name, data] of Object.entries(written)) allFiles[name] = sha(data);
  add({ schema: 'print-to-pdf/case-seal', schemaVersion: 1, caseId: last.caseId, at: last.at, action: 'locked', members: last.members, root: last.root, files: allFiles });
  // case.json and the signature come before the seal: a case is complete
  // only once its seal is there, and then it is already signed.
  await writeFile(join(target, CASE_FILE), caseJson, { flag: 'wx', mode: 0o644 });
  await signState(target, statementOf(state.info.caseId, { ...publicPart, sealText: '', stamps: await stampHashes(target) }, lines, last.at), signingKey.secretKey);
  await writeFile(join(target, SEAL_FILE), `${lines.join('\n')}\n`, { flag: 'wx', mode: 0o644 });
  return { caseId: state.info.caseId, members: last.members, root: last.root, files: Object.keys(allFiles).length, ...(plainShares.length === 0 ? {} : { plainShares }), ...(caseRecipientKind === undefined ? {} : { caseRecipientKind }), fingerprint: fingerprintOf(state.info.caseId, signing) };
}

/** Result of checking an encrypted case without a key. */
export interface SealCheck {
  readonly ok: boolean;
  readonly caseId?: string;
  readonly events: number;
  readonly members: number;
  readonly root?: string;
  readonly stamps: { readonly valid: number; readonly invalid: number; readonly last?: Date };
  readonly problem?: string;
  /** Set if the case was destroyed by destroying its keys. */
  readonly destroyed?: { readonly at: string; readonly stampedAt?: Date; readonly unfinished?: true };
  /** The signatures of the public state (see casesign.ts). */
  readonly signature?: SignatureCheck;
  /** True if everything but the signature is in order (chain, files, stamps). */
  readonly structuralOk?: boolean;
  /** True if a key holder's step was cut short (a journal is waiting). */
  readonly pending?: true;
  /** Encrypted files the seal does not cover (left by an interrupted capture, or planted); never opened. */
  readonly unlisted?: readonly string[];
}

/**
 * What: Tells whether a folder holds files that only an encrypted case has.
 * Why: case.json alone decides nothing: someone could strip its
 *   "encrypted" field so that later captures are written in plain text.
 * Security/quality: Read-only; callers refuse plain-case work on such a
 *   folder.
 */
export async function hasEncryptedFiles(dir: string): Promise<boolean> {
  for (const name of [SEAL_FILE, INFO_AGE, LOG_AGE, KEYS, RECIPIENTS]) if (await stat(join(dir, name)).then(() => true, () => false)) return true;
  return false;
}

/** True if the folder holds an encrypted case. */
export async function isEncryptedCase(dir: string): Promise<boolean> {
  try {
    return (JSON.parse(await readFile(join(dir, CASE_FILE), 'utf8')) as { encrypted?: unknown }).encrypted !== undefined;
  } catch {
    return false;
  }
}

/**
 * What: Checks an encrypted case without any key.
 * Why: Anyone (a court, a partner) can confirm that the locked case is
 *   whole, complete as sealed and dated, without being able to read it.
 * Security/quality: The seal chain and own hashes; member counts and roots
 *   in order; each encrypted file against its hash; each public stamp
 *   against the hash of its log line, with times never going back.
 */
export async function checkSeal(dir: string, lists?: TrustedLists, fingerprint?: string, given?: Snapshot): Promise<SealCheck> {
  const empty = { events: 0, members: 0, stamps: { valid: 0, invalid: 0 } };
  // The public part is read once; the caller may pass what it read itself,
  // so that what is checked is exactly what it then uses.
  let snapshot: Snapshot;
  try {
    snapshot = given ?? (await takeSnapshot(dir));
  } catch {
    return { ...empty, ok: false, problem: `${SEAL_FILE}, ${CASE_FILE} or a recipient file missing or unreadable` };
  }
  // A step a key holder left half done is finished by the next change
  // (or by opening); until then the case is reported as such.
  if (await stat(join(dir, PENDING_FILE)).then(() => true, () => false)) return { ...empty, ok: false, pending: true, problem: `a step was cut short (${PENDING_FILE}); the next command that changes or opens the case finishes it if it is signed, or drops it` };
  const text = snapshot.sealText;
  const lines = text.split('\n').filter((l) => l !== '');
  const seals: SealLine[] = [];
  let previous: string | undefined;
  for (const [i, line] of lines.entries()) {
    let s: SealLine;
    try {
      s = JSON.parse(line) as SealLine;
    } catch {
      return { ...empty, ok: false, problem: `line ${i + 1}: not JSON` };
    }
    const { sha256, ...rest } = s;
    if (sha(JSON.stringify(rest)) !== sha256 || s.seq !== i + 1 || s.schema !== 'print-to-pdf/case-seal') return { ...empty, ok: false, problem: `line ${i + 1}: changed or out of order` };
    if (s.prev !== (previous === undefined ? null : sha(previous))) return { ...empty, ok: false, problem: `line ${i + 1}: link broken` };
    if (seals.length > 0 && s.caseId !== (seals[0] as SealLine).caseId) return { ...empty, ok: false, problem: `line ${i + 1}: another case` };
    seals.push(s);
    previous = line;
  }
  // The roots must follow from the public leaves of the event lines. Seals
  // written before leaves were added (version 0.18) carry none; for them
  // the roots are checked when the case is opened.
  let members: Array<{ captureId: string; manifestSha256: string; folder: string }> = [];
  const withLeaves = seals.some((x) => x.change !== undefined) || seals.every((x) => x.members === 0);
  for (const s of withLeaves ? seals.filter((x) => x.action === 'event') : []) {
    if (s.change === 'added' && s.captureId !== undefined && s.manifestSha256 !== undefined) members.push({ captureId: s.captureId, manifestSha256: s.manifestSha256, folder: 'x' });
    if (s.change === 'removed') members = members.filter((m) => m.captureId !== s.captureId);
    if (s.members !== members.length || s.root !== (await caseRoot(members))) return { ...empty, ok: false, problem: `line ${s.seq}: member count or root does not follow from the seal` };
  }
  // The last line with a file list is the current state: the last
  // "locked" line, or a final "destroyed" line after which nothing may
  // follow and whose destroyed key files must be gone.
  const locked = [...seals].reverse().find((s) => s.action === 'locked' || s.action === 'destroyed');
  if (locked?.files === undefined) return { ...empty, ok: false, problem: 'no "locked" line' };
  // A destruction must be the last line; it must name every key file the
  // case had (and only key files), and afterwards no key folder and no
  // plain working folder may exist. Leftovers mean the destruction did not
  // finish (or keys came back, for example from a backup): reported, never
  // passed as a clean destruction.
  const destroyedLine = seals.find((s) => s.action === 'destroyed');
  let unfinished: string | undefined;
  if (destroyedLine !== undefined) {
    if (destroyedLine !== seals[seals.length - 1]) return { ...empty, ok: false, problem: `line ${destroyedLine.seq}: lines follow the destruction` };
    const named = new Set(destroyedLine.destroyed ?? []);
    for (const name of named) {
      if (!isKeyFile(name) || /(^|\/)\.\.(\/|$)/u.test(name)) return { ...empty, ok: false, problem: `bad file name ${name}` };
    }
    const before = [...seals].reverse().find((s) => s.action === 'locked');
    for (const name of Object.keys(before?.files ?? {})) {
      if (isKeyFile(name) && !named.has(name)) return { ...empty, ok: false, problem: `${name}: key file not listed as destroyed` };
    }
    for (const name of Object.keys(destroyedLine.files ?? {})) {
      if (isKeyFile(name)) return { ...empty, ok: false, problem: `${name}: key file listed as kept` };
    }
    const left = await leftovers(dir);
    if (left.length > 0) unfinished = left.join(', ');
  }
  for (const [name, hash] of Object.entries(locked.files)) {
    if (/(^|\/)\.\.(\/|$)/u.test(name) || name.startsWith('/')) return { ...empty, ok: false, problem: `bad file name ${name}` };
    const data = await readFile(join(dir, name)).catch(() => undefined);
    if (data === undefined || sha(data) !== hash) return { ...empty, ok: false, problem: `${name}: missing or changed` };
  }
  let valid = 0;
  let invalid = 0;
  let last: Date | undefined;
  const events = seals.filter((s) => s.action === 'event');
  for (const [i, s] of events.entries()) {
    const tsr = await readFile(join(dir, SEAL_STAMPS, `${i + 1}.tsr`)).catch(() => undefined);
    if (tsr === undefined || s.eventSha256 === undefined) continue;
    try {
      const anchors = lists === undefined ? undefined : (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain);
      const { token } = await verifyTimeStamp(new Uint8Array(tsr), Buffer.from(s.eventSha256, 'hex'), undefined, anchors);
      if (last !== undefined && token.genTime.getTime() < last.getTime() - 1000) invalid += 1;
      else {
        valid += 1;
        last = token.genTime;
      }
    } catch {
      invalid += 1;
    }
  }
  // A stamp file for a seal line that does not exist means lines were cut
  // off the end (for example to hide a destruction).
  // The same holds for event stamps beyond the last event; other names do
  // not belong there at all.
  // Only names of time-stamps count; system files such as ".DS_Store" or
  // "._1.tsr" on sticks are ignored. A stamp over a seal line exists only
  // for a destruction line.
  for (const name of await readdir(join(dir, SEAL_STAMPS)).catch(() => [] as string[])) {
    if (!STAMP_NAME.test(name)) continue;
    const sealStamp = /^seal-(\d+)\.tsr$/u.exec(name);
    const eventStamp = /^(\d+)\.tsr$/u.exec(name);
    if (sealStamp !== null ? Number(sealStamp[1]) > lines.length || seals[Number(sealStamp[1]) - 1]?.action !== 'destroyed' : Number(eventStamp?.[1]) > events.length) {
      return { ...empty, ok: false, problem: `${SEAL_STAMPS}/${name}: time-stamp for a missing seal line` };
    }
  }
  // Encrypted files the seal does not list are reported and never opened.
  const unlisted: string[] = [];
  for (const folder of [ITEMS, LOG_DIR, KEYS]) {
    for (const n of await readdir(join(dir, folder)).catch(() => [] as string[])) if (!n.startsWith('.') && locked.files[`${folder}/${n}`] === undefined) unlisted.push(`${folder}/${n}`);
  }
  // A destruction line may carry its own time-stamp over the exact line.
  let destroyedStampedAt: Date | undefined;
  if (destroyedLine !== undefined) {
    const tsr = await readFile(join(dir, SEAL_STAMPS, `seal-${destroyedLine.seq}.tsr`)).catch(() => undefined);
    if (tsr !== undefined) {
      try {
        const anchors = lists === undefined ? undefined : (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain);
        destroyedStampedAt = (await verifyTimeStamp(new Uint8Array(tsr), Buffer.from(sha(lines[destroyedLine.seq - 1] as string), 'hex'), undefined, anchors)).token.genTime;
      } catch {
        invalid += 1;
      }
    }
  }
  // The newest signature must cover this state (and match the expected
  // fingerprint, when one is given).
  const signature = await checkSignatures(dir, locked.caseId, snapshot, lines, fingerprint);
  const structural = invalid === 0 && unfinished === undefined;
  const problem = unfinished !== undefined ? `destruction unfinished; still present: ${unfinished}` : signature.problem === undefined ? undefined : `signature: ${signature.problem}${signature.detail === undefined ? '' : ` (${signature.detail})`}`;
  return {
    ok: structural && signature.problem === undefined,
    structuralOk: structural,
    ...(problem === undefined ? {} : { problem }),
    signature,
    caseId: locked.caseId,
    events: events.length,
    members: locked.members,
    root: locked.root,
    stamps: { valid, invalid, ...(last === undefined ? {} : { last }) },
    ...(destroyedLine === undefined ? {} : { destroyed: { at: destroyedLine.at, ...(destroyedStampedAt === undefined ? {} : { stampedAt: destroyedStampedAt }), ...(unfinished === undefined ? {} : { unfinished: true as const }) } }),
    ...(unlisted.length === 0 || destroyedLine !== undefined ? {} : { unlisted }),
  };
}

/** Runs the age program to decrypt with a plugin identity file. */
async function ageProgram(data: Uint8Array, identityFile: string): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const child = execFile('age', ['--decrypt', '-i', identityFile], { encoding: 'buffer', maxBuffer: 4 * 1024 * 1024 * 1024, timeout: 300_000 }, (error, stdout) => {
      if (error) reject(new CryptError('age-program', (error as Error).message.slice(0, 200)));
      else resolve(new Uint8Array(stdout));
    });
    child.stdin?.end(Buffer.from(data));
  });
}

/**
 * What: Rebuilds the shared identity from k plain shares.
 * Why: Variant A (emergency, unsealing, deletion) and variant B (always).
 * Security/quality: Every share must belong to this case and the same
 *   shared key, with distinct indexes; the result must match the recorded
 *   recipient hash, so a wrong or forged share is found before any use.
 */
async function sharedIdentity(caseId: string, shares: readonly string[], recorded: readonly string[]): Promise<string> {
  const parsed = shares.map((t) => JSON.parse(t) as Share);
  const first = parsed[0];
  if (first === undefined) throw new CryptError('bad-share', 'none');
  for (const s of parsed) {
    if (s.schema !== 'print-to-pdf/case-key-share' || s.caseId !== caseId || s.sharedRecipientSha256 !== first.sharedRecipientSha256 || s.k !== first.k) throw new CryptError('bad-share', `${s.index}`);
  }
  if (new Set(parsed.map((s) => s.index)).size !== parsed.length || parsed.length < first.k) throw new CryptError('bad-share', `${parsed.length}/${first.k}`);
  const identity = new TextDecoder().decode(await combine(parsed.slice(0, first.k).map((s) => new Uint8Array(Buffer.from(s.share, 'base64')))));
  if (!identity.startsWith('AGE-SECRET-KEY-PQ-1')) throw new CryptError('bad-share', 'combine');
  const recipient = await identityToRecipient(identity);
  if (sha(recipient) !== first.sharedRecipientSha256 || !recorded.includes(sha(recipient))) throw new CryptError('bad-share', 'recipient');
  return identity;
}

/**
 * What: Rebuilds the symmetric case key from k plain shares (format 2).
 * Why: Variants A and B open with shares of the case key.
 * Security/quality: Shares must belong to this case and the same key, with
 *   distinct indexes; the result must have the recorded hash.
 */
async function caseKeyFromShares(caseId: string, shares: readonly string[], expectedK?: number): Promise<string> {
  let parsed: CaseKeyShare[];
  try {
    parsed = shares.map((t) => JSON.parse(t) as CaseKeyShare);
  } catch {
    throw new CryptError('bad-share', 'not a key share');
  }
  const first = parsed[0];
  if (first === undefined) throw new CryptError('bad-share', 'none');
  const k = expectedK ?? first.k;
  for (const x of parsed) if (x.schema !== 'print-to-pdf/case-key-share' || x.schemaVersion !== 2 || x.caseId !== caseId || x.caseKeySha256 !== first.caseKeySha256 || x.k !== k) throw new CryptError('bad-share', `${x.index}`);
  // The same share given twice (under any index) counts once: the Shamir
  // x-coordinate is the last byte of the share itself.
  const byX = new Map<number, Uint8Array>();
  for (const x of parsed) {
    const bytes = new Uint8Array(Buffer.from(x.share, 'base64'));
    if (bytes.length < 2) throw new CryptError('bad-share', `${x.index}`);
    byX.set(bytes[bytes.length - 1] as number, bytes);
  }
  const distinct = [...byX.values()];
  if (distinct.length < k) throw new CryptError('bad-share', `${distinct.length}/${k}`);
  // A damaged share among the first k must not block opening when more
  // shares were given: every k-subset is tried (bounded), and only a result
  // with the recorded hash counts.
  const subsets = (from: number, size: number): number[][] => (size === 0 ? [[]] : from >= distinct.length ? [] : [...subsets(from + 1, size - 1).map((s) => [from, ...s]), ...subsets(from + 1, size)]);
  for (const pick of subsets(0, k).slice(0, 1000)) {
    try {
      const key = new TextDecoder().decode(await combine(pick.map((i) => distinct[i] as Uint8Array)));
      if (key.startsWith('ptp-ck1-') && sha(key) === first.caseKeySha256) return key;
    } catch {
      // try the next subset
    }
  }
  throw new CryptError('bad-share', 'combine');
}

/**
 * What: Works out every key the user holds for a format 2 case: the case
 *   key (given, from the passphrase or from shares), the case's own
 *   recipient that the case key unlocks, and personal keys.
 * Why: Opening and resealing need the same keys.
 * Security/quality: A wrong passphrase or case key is reported as such;
 *   keys stay in memory only.
 */
async function openingKeys(dir: string, caseId: string, keys: CaseKeys, external?: (data: Uint8Array) => Promise<Uint8Array>, env: NodeJS.ProcessEnv = process.env): Promise<OpeningKeys> {
  return (await openingKeysWithOwn(dir, caseId, keys, external, env)).opening;
}

/**
 * What: Reads the key shares sealed to holders that the given personal keys
 *   open (shares/<i>.age with their envelopes).
 * Why: Holders of sealed shares pass their own key file; without this only
 *   plain share files could be used.
 * Security/quality: Only envelopes of the shares folder are tried; a share
 *   that a key does not open is skipped silently.
 */
async function holderShares(dir: string, personal: OpeningKeys, env: NodeJS.ProcessEnv): Promise<string[]> {
  if ((personal.pqIdentities ?? []).length === 0 && (personal.mceSecretKeys ?? []).length === 0 && personal.pqExternal === undefined) return [];
  const found: string[] = [];
  for (const n of (await readdir(join(dir, SHARES)).catch(() => [] as string[])).filter((x) => /^\d+\.age$/u.test(x))) {
    const name = `${SHARES}/${n}`;
    const envelope = await readFile(join(dir, envelopeName(name)), 'utf8').then((t) => JSON.parse(t) as Envelope, () => undefined);
    if (envelope?.file !== name) continue;
    const fileKey = await fileKeyOf(envelope, personal, env).catch((error: unknown) => {
      if (error instanceof KeyError && error.reason === 'no-mceliece') throw error;
      return undefined;
    });
    if (fileKey === undefined) continue;
    found.push(new TextDecoder().decode(await openWithKey(new Uint8Array(await readFile(join(dir, name))), fileKey)));
  }
  return found;
}

/**
 * What: Reads the content of the case's own key: the secret, and (since
 *   signatures exist) the signing public key the case was made with.
 * Why: Older cases hold the bare secret; newer ones a small record.
 * Security/quality: The content was opened with the case key, so the
 *   signing public key in it is authentic.
 */
function ownKeyOf(text: string): { secret: string; signingPublicKey?: string } {
  // Older cases hold the key itself (age text or a key file, which is JSON
  // of another kind); newer ones a record of this schema.
  let r: { schema?: string; secret?: string; signingPublicKey?: string } | undefined;
  try {
    r = JSON.parse(text) as typeof r;
  } catch {
    r = undefined;
  }
  if (r?.schema !== OWN_KEY_SCHEMA) return { secret: text };
  if (typeof r.secret !== 'string') throw new CryptError('wrong-key', 'case key');
  return { secret: r.secret, ...(typeof r.signingPublicKey === 'string' ? { signingPublicKey: r.signingPublicKey } : {}) };
}

/** Like openingKeys, but also returns the case's own keys on their own. */
async function openingKeysWithOwn(dir: string, caseId: string, keys: CaseKeys, external?: (data: Uint8Array) => Promise<Uint8Array>, env: NodeJS.ProcessEnv = process.env): Promise<{ opening: OpeningKeys; own: OpeningKeys; ownSigningPublicKey?: string }> {
  let caseKey: string | undefined = keys.caseKeys?.[0];
  if (keys.passphrase !== undefined) {
    try {
      caseKey = new TextDecoder().decode(await openWithKey(new Uint8Array(await readFile(join(dir, CASEKEY_PASS))), keys.passphrase));
    } catch {
      throw new CryptError('wrong-key', 'passphrase');
    }
  }
  const personal: OpeningKeys = joinKeys({ pqIdentities: keys.identities ?? [], mceSecretKeys: keys.mceSecretKeys ?? [] }, external === undefined ? {} : { pqExternal: external });
  const info = await readFile(join(dir, CASE_FILE), 'utf8').then((t) => JSON.parse(t) as { encrypted?: { shares?: { k?: number } } }, () => undefined);
  const k = info?.encrypted?.shares?.k;
  const sealed = k === undefined ? [] : await holderShares(dir, personal, env);
  const allShares = [...(keys.shares ?? []), ...sealed];
  if ((keys.shares ?? []).length > 0 || (k !== undefined && sealed.length >= k)) caseKey = await caseKeyFromShares(caseId, allShares, k);
  let own: OpeningKeys = {};
  let ownSigningPublicKey: string | undefined;
  if (caseKey !== undefined) {
    const wrapped = await readFile(join(dir, CASE_RECIPIENT)).catch(() => undefined);
    if (wrapped !== undefined) {
      try {
        const record = ownKeyOf(new TextDecoder().decode(await openWithKey(new Uint8Array(wrapped), caseKey)));
        own = parseSecret(record.secret);
        ownSigningPublicKey = record.signingPublicKey;
      } catch {
        throw new CryptError('wrong-key', 'case key');
      }
    }
  }
  return { opening: joinKeys(own, caseKey === undefined ? {} : { caseKey }, personal), own, ...(ownSigningPublicKey === undefined ? {} : { ownSigningPublicKey }) };
}

/**
 * What: Opens the case's signing key and makes sure it can be trusted:
 *   it is the key case.json names, it was made for the recipients and the
 *   case.json found now, and it is anchored outside the folder.
 * Why: A key holder must never sign a state an attacker prepared: a
 *   swapped signing key, a planted one, or a changed recipient list that
 *   someone made look signed by deleting the signatures.
 * Security/quality:
 *   - Anchored means: opened through the case key (no attacker without
 *     the case key can wrap a key that way), or matching the fingerprint
 *     the user gave or this device pinned. Opened only through a public
 *     recipient and with no fingerprint, it is not trusted.
 *   - The encrypted record names the recipient files and case.json it was
 *     made for; any difference is refused.
 *   - The secret stays in memory only.
 */
async function trustedSigning(dir: string, caseId: string, snapshot: Snapshot, opening: OpeningKeys, expected: string | undefined, env: NodeJS.ProcessEnv): Promise<SigningSecret> {
  const info = JSON.parse(new TextDecoder().decode(snapshot.caseJson)) as { encrypted?: { signing?: SigningInfo } };
  const signing = info.encrypted?.signing;
  if (signing === undefined) throw new CryptError('not-anchored', 'no signing key');
  const envelope = await readFile(join(dir, envelopeName(SIGNING_AGE)), 'utf8').then((t) => JSON.parse(t) as Envelope, () => undefined);
  if (envelope?.file !== SIGNING_AGE) throw new CryptError('not-anchored', 'no signing key');
  let fileKey: string | undefined;
  let byCaseKey = false;
  if (envelope.caseKey !== undefined && opening.caseKey !== undefined) {
    fileKey = await openWithKey(new Uint8Array(Buffer.from(envelope.caseKey, 'base64')), opening.caseKey).then((k) => new TextDecoder().decode(k), () => undefined);
    byCaseKey = fileKey !== undefined;
  }
  // In a case with a case key every real signing key is wrapped to it; one
  // that the case key does not open was put there by someone else.
  if (opening.caseKey !== undefined && !byCaseKey) throw new CryptError('signing-key-swapped', SIGNING_AGE);
  fileKey ??= await fileKeyOf(envelope, opening, env).catch(() => undefined);
  if (fileKey === undefined) throw new CryptError('not-anchored', 'the keys given do not open the signing key');
  let record: SigningSecret;
  try {
    record = JSON.parse(new TextDecoder().decode(await openWithKey(new Uint8Array(await readFile(join(dir, SIGNING_AGE))), fileKey))) as SigningSecret;
  } catch {
    throw new CryptError('signing-key-swapped', 'unreadable');
  }
  if (record.schema !== 'print-to-pdf/case-signing-key' || record.caseId !== caseId || publicKeyOfSecret(record.secretKey) !== record.publicKey || record.publicKey !== signing.publicKey) throw new CryptError('signing-key-swapped', SIGNING_AGE);
  const byFingerprint = expected !== undefined && normaliseFingerprint(expected) === fingerprintOf(caseId, signing);
  if (expected !== undefined && !byFingerprint) throw new CryptError('signature', 'fingerprint-mismatch');
  if (!byCaseKey && !byFingerprint) throw new CryptError('not-anchored', 'pass --case-fingerprint');
  if (JSON.stringify(recipientHashes(snapshot)) !== JSON.stringify(record.recipients)) throw new CryptError('state-changed', 'recipients');
  if (sha(snapshot.caseJson) !== record.caseJsonSha256) throw new CryptError('state-changed', CASE_FILE);
  return record;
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
export async function openCase(dir: string, target: string, keys: CaseKeys, lists?: TrustedLists, options: { readonly fingerprint?: string; readonly tolerateSignature?: boolean } = {}): Promise<{ members: number; root: string; signatureProblem?: string }> {
  // With an expected fingerprint a signature problem stops the opening (it
  // may be another case); without one the key holder still gets their
  // evidence, with a warning, as the full case check below decides.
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
  const sealLinesNow = snapshot.sealText.split('\n').filter((l) => l !== '');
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
    const resolved = await openingKeysWithOwn(dir, info.caseId, keys, external).catch((error: unknown) => {
      if (seal.destroyed !== undefined) throw new CryptError('destroyed', seal.destroyed.at);
      throw error;
    });
    const { opening, ownSigningPublicKey } = resolved;
    if (opening.caseKey === undefined && (opening.pqIdentities ?? []).length === 0 && (opening.mceSecretKeys ?? []).length === 0 && external === undefined) throw new CryptError('no-key', dir);
    // The case's own key (wrapped with the case key) names the signing key
    // the case was made with; if case.json names none or another, the
    // public part was changed: a destruction line then does not count.
    if (ownSigningPublicKey !== undefined && info.encrypted.signing?.publicKey !== ownSigningPublicKey) {
      const problem = info.encrypted.signing === undefined ? 'no-signing' : 'signing-key-swapped';
      signatureProblem = problem;
      if (options.fingerprint !== undefined || seal.destroyed !== undefined) throw new CryptError('signature', problem);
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
    return { ...(await openInto(target, info.caseId, sealLinesNow, dir, openFile, lists)), ...(signatureProblem === undefined ? {} : { signatureProblem }) };
  } catch (error) {
    // The target was empty before; nothing of a failed opening stays.
    for (const n of await readdir(target).catch(() => [] as string[])) if (!n.startsWith('.')) await rm(join(target, n), { recursive: true, force: true }).catch(() => undefined);
    throw error;
  }
}

/** Second half of openCase: decrypts the listed files into the target. */
async function openInto(target: string, caseId: string, sealText: readonly string[], dir: string, openFile: (name: string) => Promise<Uint8Array>, lists?: TrustedLists): Promise<{ members: number; root: string }> {
  const allSeals = sealText.map((l) => JSON.parse(l) as SealLine);
  const listed = Object.keys([...allSeals].reverse().find((s) => s.action === 'locked')?.files ?? {});
  // The first lines are in log.age; lines appended later each have a file.
  const logLines = new TextDecoder().decode(await openFile(LOG_AGE)).split('\n').filter((l) => l !== '');
  const later = listed.filter((n) => new RegExp(`^${LOG_DIR}/\\d+\\.age$`, 'u').test(n)).sort((a, b) => Number.parseInt(a.slice(LOG_DIR.length + 1), 10) - Number.parseInt(b.slice(LOG_DIR.length + 1), 10));
  for (const name of later) logLines.push(new TextDecoder().decode(await openFile(name)).trim());
  const log = new TextEncoder().encode(`${logLines.join('\n')}\n`);
  const sealLines = allSeals.filter((s) => s.action === 'event');
  if (logLines.length !== sealLines.length || logLines.some((l, i) => sha(l) !== sealLines[i]?.eventSha256)) throw new CryptError('broken', 'log does not match the seal');
  // The public leaves in the seal must say what the log says.
  for (const [i, l] of logLines.entries()) {
    const ev = JSON.parse(l) as CaseEvent;
    const s = sealLines[i] as SealLine;
    if (s.members !== ev.members || s.root !== ev.root) throw new CryptError('broken', `seal line ${s.seq} does not match the log`);
    if (s.change !== undefined && (s.change !== ev.action || s.captureId !== ev.captureId || s.manifestSha256 !== ev.manifestSha256)) throw new CryptError('broken', `seal line ${s.seq} does not match the log`);
  }
  if (!(await checkCaseLog(logLines.join('\n'), caseId)).ok) throw new CryptError('broken', 'log');
  await writeFile(join(target, CASE_FILE), await openFile(INFO_AGE), { flag: 'wx', mode: 0o644 });
  await writeFile(join(target, CASE_LOG_FILE), log, { flag: 'wx', mode: 0o644 });
  // Only real time-stamp files are taken over (no system files or links).
  for (const n of (await readdir(join(dir, SEAL_STAMPS)).catch(() => [] as string[])).filter((x) => /^\d+\.tsr$/u.test(x))) {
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
  if (!check.ok) throw new CryptError('broken', 'opened case fails the case check');
  return { members: check.members, root: check.root ?? '' };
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
    readonly now?: Date;
    readonly stamp?: (line: Uint8Array) => Promise<{ readonly response: Uint8Array; readonly genTime: Date } | undefined>;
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
  const snapshot = await takeSnapshot(dir).catch(() => {
    throw new CryptError('broken', 'case.json, the seal or a recipient file is missing or unreadable');
  });
  const seal = await checkSeal(dir, options.lists, options.fingerprint, snapshot);
  if (seal.destroyed !== undefined) throw new CryptError('destroyed', seal.destroyed.at);
  if (seal.signature?.problem !== undefined) throw new CryptError('signature', seal.signature.problem);
  if (!seal.ok) throw new CryptError('broken', seal.problem ?? 'seal');
  const snapLines = snapshot.sealText.split('\n').filter((l) => l !== '');
  if (options.pin !== undefined && !continuesPin(options.pin, snapLines)) throw new CryptError('signature', 'rolled-back');
  const info = JSON.parse(new TextDecoder().decode(snapshot.caseJson)) as { caseId: string; encrypted?: { format?: string; recipients: Array<{ id?: string }> } };
  if (info.encrypted === undefined) throw new CryptError('not-encrypted', dir);
  if (info.encrypted.format !== FORMAT_V2) throw new CryptError('broken', 'this encrypted case was made by an older version; open it and encrypt it again to add captures');
  // The public recipients kept in the case are all that is needed.
  const recipients: PublicRecipient[] = [];
  for (const r of info.encrypted.recipients) {
    const bytes = snapshot.recipients.get(`${RECIPIENTS}/${r.id ?? ''}.pub`);
    if (bytes === undefined) throw new CryptError('broken', `${RECIPIENTS}/${r.id ?? ''}.pub`);
    const parsed = parseRecipient(new TextDecoder().decode(bytes));
    // The file must hold the key its name promises.
    if (recipientId(parsed) !== r.id) throw new CryptError('broken', `${RECIPIENTS}/${r.id ?? ''}.pub does not match its name`);
    recipients.push(parsed);
  }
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
  const next = await nextCaseLineAfter({ seq: events.length, sha256: lastEvent.eventSha256 }, members, {
    at: formatIsoWithOffset(now, localOffsetMinutes(now)),
    caseId: info.caseId,
    action: 'added',
    member: { captureId, manifestSha256: sha(manifest), folder },
    ...(options.actor === undefined ? {} : { actor: options.actor }),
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
  for (const [name, data] of [[lineFile, new TextEncoder().encode(`${next.line}\n`)], [itemFile, await buildZip(entries, new Date(0))]] as const) {
    const { cipher, envelope } = await lockFile(name, data, { recipients }, env);
    newFiles[name] = cipher;
    newFiles[envelopeName(name)] = new TextEncoder().encode(`${JSON.stringify(envelope)}\n`);
  }
  // The time-stamp is fetched before anything is written, so a slow or
  // interrupted request leaves the case untouched.
  let stamp: { readonly response: Uint8Array; readonly genTime: Date } | undefined;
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
    } catch {
      stampFailed = true;
    }
  }
  // A pin is returned only for the fingerprint the caller expected.
  const fp = options.fingerprint !== undefined && seal.signature?.matches === true ? seal.signature.fingerprint : undefined;
  return { event, ...(stampedAt === undefined ? {} : { stampedAt }), ...(stampFailed ? { stampFailed: true as const } : {}), ...(fp === undefined ? {} : { pin: pinAt(fp, out, options.pin?.verified ?? false) }) };
}

/** A capture added without a key that a key holder confirms. */
export interface ConfirmedCapture {
  readonly captureId: string;
  readonly at: string;
  /** Whether a time-stamp file for its event is there. */
  readonly stamped: boolean;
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
 * What: Replaces the seal with new lines if it still holds the old ones.
 * Why: Two runs on the same case (a capture and a reseal, say) must not
 *   overwrite each other's lines.
 * Security/quality: New file plus rename (never half a seal); the old
 *   content is compared right before the rename and checked after it; a
 *   change in between is reported, never silently lost. The small window
 *   left between compare and rename is caught by the check afterwards.
 */
async function replaceSeal(dir: string, before: readonly string[], after: readonly string[]): Promise<void> {
  const text = `${after.join('\n')}\n`;
  const tmp = join(dir, `${SEAL_FILE}.${randomUUID()}.tmp`);
  await writeFile(tmp, text, { flag: 'wx', mode: 0o644 });
  const now = (await readFile(join(dir, SEAL_FILE), 'utf8')).split('\n').filter((l) => l !== '');
  if (now.length !== before.length || now.some((l, i) => l !== before[i])) {
    await rm(tmp, { force: true });
    throw new CryptError('broken', 'the case changed meanwhile; please try again');
  }
  await rename(tmp, join(dir, SEAL_FILE));
  if ((await readFile(join(dir, SEAL_FILE), 'utf8')) !== text) throw new CryptError('broken', 'the case changed meanwhile; please check it');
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
  const snapshot = await takeSnapshot(dir).catch(() => {
    throw new CryptError('broken', 'case.json, the seal or a recipient file is missing or unreadable');
  });
  const seal = await checkSeal(dir, lists, fingerprint, snapshot);
  if (seal.destroyed !== undefined) throw new CryptError('destroyed', seal.destroyed.at);
  if (seal.structuralOk !== true) throw new CryptError('broken', seal.problem ?? 'seal');
  // Never on a case whose signature does not hold: that would bless
  // whatever someone changed.
  const sig = seal.signature;
  if (sig?.problem !== undefined) throw new CryptError('signature', sig.problem);
  const info = JSON.parse(new TextDecoder().decode(snapshot.caseJson)) as { caseId: string; encrypted?: { format?: string; signing?: SigningInfo } };
  if (info.encrypted?.format !== FORMAT_V2) throw new CryptError('old-format', dir);
  const { opening, own, ownSigningPublicKey } = await openingKeysWithOwn(dir, info.caseId, keys, undefined, env);
  if (opening.caseKey === undefined) throw new CryptError('no-key', 'reseal needs the case key (passphrase or shares)');
  if (ownSigningPublicKey !== undefined && info.encrypted.signing?.publicKey !== ownSigningPublicKey) throw new CryptError('signature', info.encrypted.signing === undefined ? 'no-signing' : 'signing-key-swapped');
  // A signed case is resealed only with a trusted signing key, and only
  // after captures added without a key were opened and checked.
  const record = sig?.state === 'none' ? undefined : await trustedSigning(dir, info.caseId, snapshot, opening, fingerprint, env);
  if (record !== undefined && (sig?.unsignedCaptures ?? 0) > 0) await verifyByOpening(dir, keys, snapshot, lists);
  const isOwn = async (envelope: Envelope, stanza: Envelope['recipients'][number]): Promise<boolean> =>
    (await fileKeyOf({ schema: envelope.schema, schemaVersion: envelope.schemaVersion, file: envelope.file, recipients: [stanza] }, own, env).catch(() => undefined)) !== undefined;
  const lines = snapshot.sealText.split('\n').filter((l) => l !== '');
  const seals = lines.map((l) => JSON.parse(l) as SealLine);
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
    const nowSeal = (await readFile(join(dir, SEAL_FILE), 'utf8')).split('\n').filter((l) => l !== '');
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

/**
 * What: Writes an encrypted case anew into another folder, with other
 *   recipients, passphrase or shares; also turns format 1 into format 2.
 * Why: People leave or join, keys get lost or exposed, and older cases
 *   should move to the format without lattice dependence.
 * Security/quality: The case is opened (and fully checked) into a private
 *   temporary folder, encrypted into the target and the temporary folder
 *   removed; the case log, its time-stamps and the case identity stay the
 *   same. The old case is left as it is (deleting it is the user's step).
 *   Plain text touches the disk while this runs (also removed on Ctrl+C
 *   or a stop signal, but not after a crash or power loss); the guide asks
 *   for disk encryption.
 */
export async function rekeyCase(dir: string, target: string, keys: CaseKeys, next: EncryptOptions, lists?: TrustedLists, env: NodeJS.ProcessEnv = process.env, fingerprint?: string): Promise<Awaited<ReturnType<typeof encryptCase>>> {
  // The same rule as for signing: a new case (with a fresh signature) is
  // made only from a case whose signature holds and whose captures added
  // without a key were confirmed; otherwise forged lines would be blessed.
  await finishInterrupted(dir);
  const snapshot = await takeSnapshot(dir).catch(() => {
    throw new CryptError('broken', 'case.json, the seal or a recipient file is missing or unreadable');
  });
  const seal = await checkSeal(dir, lists, fingerprint, snapshot);
  if (seal.destroyed !== undefined) throw new CryptError('destroyed', seal.destroyed.at);
  if (seal.signature?.problem !== undefined) throw new CryptError('signature', seal.signature.problem);
  if ((seal.signature?.unsignedCaptures ?? 0) > 0) throw new CryptError('signature', 'unconfirmed');
  const info = JSON.parse(new TextDecoder().decode(snapshot.caseJson)) as { caseId: string; encrypted?: { format?: string } };
  if (seal.signature?.state === 'valid') {
    const { opening } = await openingKeysWithOwn(dir, info.caseId, keys, undefined, env);
    await trustedSigning(dir, info.caseId, snapshot, opening, fingerprint, env);
  }
  const staging = await mkdtemp(join(tmpdir(), 'ptp-rekey-'));
  const forget = removeOnSignal(staging);
  try {
    const opened = await openCase(dir, join(staging, 'case'), keys, lists, fingerprint === undefined ? {} : { fingerprint });
    if (opened.signatureProblem !== undefined) throw new CryptError('signature', opened.signatureProblem);
    const after = await takeSnapshot(dir).catch(() => undefined);
    if (after === undefined || !sameSnapshot(snapshot, after)) throw new CryptError('state-changed', 'changed while it was being checked');
    return await encryptCase(join(staging, 'case'), target, next, lists, env);
  } finally {
    await rm(staging, { recursive: true, force: true });
    forget();
  }
}

/** Key folders: everything that can turn ciphertext back into data. */
const KEY_FOLDERS = [KEYS, 'casekey', SHARES] as const;

/**
 * What: Tells whether a seal file name lies in a key folder.
 * Why: The destruction line must list all of these and keep none.
 * Security/quality: Plain prefix test on names already checked for "..".
 */
function isKeyFile(name: string): boolean {
  return KEY_FOLDERS.some((f) => name.startsWith(`${f}/`));
}

/**
 * What: Lists what must not exist in a destroyed case: key folders and
 *   plain working folders (".work-*").
 * Why: Both would let someone read data that the seal says is destroyed.
 * Security/quality: Read-only; used by the seal check and to resume an
 *   unfinished destruction.
 */
async function leftovers(dir: string): Promise<string[]> {
  const left: string[] = [];
  for (const f of KEY_FOLDERS) if (await stat(join(dir, f)).then(() => true, () => false)) left.push(`${f}/`);
  for (const n of await readdir(dir).catch(() => [] as string[])) if (n.startsWith('.work-')) left.push(`${n}/`);
  return left;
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
  const info = JSON.parse(await readFile(join(dir, CASE_FILE), 'utf8')) as { caseId: string; encrypted?: { format?: string; shares?: { k: number } } };
  if (info.encrypted === undefined) throw new CryptError('not-encrypted', dir);
  if (info.encrypted.format !== FORMAT_V2) throw new CryptError('old-format', dir);
  if (options.confirm !== info.caseId) throw new CryptError('not-confirmed', info.caseId);
  const snapshot = await takeSnapshot(dir).catch(() => undefined);
  const seal = await checkSeal(dir, options.lists, options.fingerprint, snapshot);
  const text = snapshot?.sealText ?? (await readFile(join(dir, SEAL_FILE), 'utf8'));
  const lines = text.split('\n').filter((l) => l !== '');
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
    let opening: OpeningKeys;
    let ownSigningPublicKey: string | undefined;
    if (info.encrypted.shares !== undefined) {
      const fromShares = await openingKeysWithOwn(dir, info.caseId, { shares: keys.shares ?? [], identities: keys.identities ?? [], mceSecretKeys: keys.mceSecretKeys ?? [] }, undefined, env);
      if (fromShares.opening.caseKey === undefined) throw new CryptError('needs-shares', String(info.encrypted.shares.k));
      opening = { caseKey: fromShares.opening.caseKey };
      ownSigningPublicKey = fromShares.ownSigningPublicKey;
    } else {
      const resolved = await openingKeysWithOwn(dir, info.caseId, keys, undefined, env);
      opening = resolved.opening;
      ownSigningPublicKey = resolved.ownSigningPublicKey;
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
    const caseJsonSigning = (JSON.parse(new TextDecoder().decode(snapshot.caseJson)) as { encrypted?: { signing?: SigningInfo } }).encrypted?.signing;
    const downgraded = ownSigningPublicKey !== undefined && caseJsonSigning?.publicKey !== ownSigningPublicKey;
    let signingSecret: string | undefined;
    if (seal.signature?.state !== 'none' || downgraded) {
      let why: string | undefined = downgraded ? (caseJsonSigning === undefined ? 'no-signing' : 'signing-key-swapped') : seal.signature?.problem;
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

/**
 * What: A random value for every line a key holder writes.
 * Why: A signature written before its line (by design) must never fit a
 *   line someone else rebuilds later from public data.
 * Security/quality: 128 bits from the system's random source.
 */
const nonce = (): string => randomBytes(16).toString('hex');

/**
 * What: Writes a signature, runs the step it belongs to, and removes the
 *   signature again if the step fails.
 * Why: A signature for a line that never got into the seal must not stay.
 * Security/quality: Removes only the file it wrote itself.
 */
async function signedStep<T>(dir: string, statement: Parameters<typeof signState>[1], secretKey: string, step: () => Promise<T>): Promise<T> {
  await signState(dir, statement, secretKey);
  try {
    return await step();
  } catch (error) {
    // Once a journal is in place the signature belongs to it.
    if (!(await stat(join(dir, PENDING_FILE)).then(() => true, () => false))) await rm(join(dir, SIGNATURES, `${statement.seq}.json`), { force: true });
    throw error;
  }
}

/** Journal of a key holder's step that replaces files in place. */
const PENDING_FILE = 'seal.pending.json';

/** What the journal holds. */
interface Pending {
  readonly schema: 'print-to-pdf/case-pending';
  readonly schemaVersion: 1;
  /** SHA-256 of the seal before the step. */
  readonly baseSha256: string;
  /** The whole seal after the step. */
  readonly sealText: string;
  /** Files staged under temporary names and where they go. */
  readonly moves: ReadonlyArray<{ readonly from: string; readonly to: string; readonly sha256: string }>;
}

/**
 * What: Writes bytes to a new file and forces them to the disk.
 * Why: The journal and staged files must survive a power cut or a pulled
 *   stick before anything they describe is put in place.
 * Security/quality: Created exclusively (never follows a link), flushed
 *   with fsync, then closed.
 */
async function writeDurable(file: string, data: Uint8Array | string): Promise<void> {
  const handle = await open(file, 'wx', 0o644);
  try {
    await handle.writeFile(data);
    await handle.sync();
  } finally {
    await handle.close();
  }
}

/** Flushes a folder's entries (best effort; not every system allows it). */
async function syncFolder(folder: string): Promise<void> {
  const handle = await open(folder, 'r').catch(() => undefined);
  if (handle === undefined) return;
  try {
    await handle.sync().catch(() => undefined);
  } finally {
    await handle.close();
  }
}

/**
 * What: Tells whether a journal move names one of the files a key
 *   holder's step replaces, staged next to it under a temporary name.
 * Why: A journal is read from a folder others can write to; it must never
 *   move or delete anything else.
 * Security/quality: Exact allow-list of targets; the staged name must be
 *   the target plus a random suffix in the same folder; no other
 *   separators, drive letters or "..".
 */
function allowedMove(m: unknown): m is { from: string; to: string; sha256: string } {
  if (typeof m !== 'object' || m === null) return false;
  const { from, to, sha256 } = m as Record<string, unknown>;
  if (typeof from !== 'string' || typeof to !== 'string' || typeof sha256 !== 'string' || !/^[0-9a-f]{64}$/u.test(sha256)) return false;
  const target = to === CASE_FILE || to === SIGNING_AGE || to === CASE_RECIPIENT || /^keys\/[A-Za-z0-9_.-]+\.json$/u.test(to);
  if (!target || to.includes('..')) return false;
  return new RegExp(`^${to.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')}\\.[0-9a-f-]{36}\\.tmp$`, 'u').test(from);
}

/**
 * What: Tells whether a path inside the case is a plain file or absent,
 *   with no link anywhere on the way.
 * Why: A link placed by someone with write access would let a rename or
 *   removal reach outside the case.
 * Security/quality: lstat on every part; the folder itself must stay where
 *   it resolves.
 */
async function plainInside(dir: string, name: string): Promise<boolean> {
  const parts = name.split('/');
  let at = dir;
  for (const [i, part] of parts.entries()) {
    at = join(at, part);
    const info = await lstat(at).catch(() => undefined);
    if (info === undefined) return i === parts.length - 1;
    if (info.isSymbolicLink()) return false;
    if (i < parts.length - 1 ? !info.isDirectory() : !info.isFile()) return false;
  }
  return true;
}

/**
 * What: Puts staged files in place and the new seal after them, with a
 *   journal that lets the next run finish the step if this one is cut
 *   short.
 * Why: A step that replaces files in place (reseal, adding a signing key)
 *   leaves a case that fails every check if it stops between the first
 *   rename and the new seal.
 * Security/quality: The journal and staged files are flushed to disk
 *   before the first rename; the step's signature already exists. If
 *   anything fails once the journal is there, the step is finished from
 *   the journal (never half undone).
 */
async function commitStaged(dir: string, lines: readonly string[], after: readonly string[], moves: ReadonlyArray<{ readonly from: string; readonly to: string; readonly sha256: string }>): Promise<void> {
  const journal: Pending = { schema: 'print-to-pdf/case-pending', schemaVersion: 1, baseSha256: sha(`${lines.join('\n')}\n`), sealText: `${after.join('\n')}\n`, moves };
  const tmp = join(dir, `${PENDING_FILE}.${randomUUID()}.tmp`);
  await writeDurable(tmp, JSON.stringify(journal));
  await rename(tmp, join(dir, PENDING_FILE));
  for (const folder of [dir, join(dir, KEYS), join(dir, 'casekey')]) await syncFolder(folder);
  try {
    for (const m of moves) await rename(join(dir, m.from), join(dir, m.to));
    await replaceSeal(dir, lines, after);
    await rm(join(dir, PENDING_FILE), { force: true });
  } catch (error) {
    if ((await finishPending(dir)) !== 'finished') throw error;
  }
}

/**
 * What: Finishes (or drops) a step a key holder started but did not end.
 * Why: Runs at the start of every change under the case lock, so a case
 *   left half done by a crash, a pulled stick or Ctrl+C is whole again.
 * Security/quality:
 *   - Only the files a reseal or a signing-key upgrade replaces may be
 *     moved, each staged next to its target; no links are followed.
 *   - The journal must continue the current seal by exactly one key-holder
 *     line ("resealed" or "signing-key"), and that line must list every
 *     moved file with the journal's hash (case.json only in an upgrade).
 *   - A signed case is checked with the signing key in case.json as it is
 *     on disk (and the expected fingerprint, if any): a valid signature
 *     must cover the state after the step. A journal anyone else wrote
 *     cannot meet this and is dropped.
 *   - Dropping removes only staged temporary files, never a target; any
 *     unreadable or odd journal is dropped, never left to block the case.
 */
async function finishPending(dir: string, fingerprint?: string): Promise<'none' | 'finished' | 'dropped'> {
  const text = await readFile(join(dir, PENDING_FILE), 'utf8').catch(() => undefined);
  if (text === undefined) return 'none';
  let moves: Array<{ from: string; to: string; sha256: string }> = [];
  const drop = async (): Promise<'dropped'> => {
    for (const m of moves) if (await plainInside(dir, m.from)) await rm(join(dir, m.from), { force: true });
    await rm(join(dir, PENDING_FILE), { force: true });
    return 'dropped';
  };
  try {
    const j = JSON.parse(text) as Partial<Pending> | null;
    if (j === null || typeof j !== 'object' || j.schema !== 'print-to-pdf/case-pending' || j.schemaVersion !== 1 || typeof j.sealText !== 'string' || typeof j.baseSha256 !== 'string' || !Array.isArray(j.moves)) return await drop();
    if (!j.moves.every(allowedMove)) return await drop();
    moves = j.moves.map((m) => ({ ...m }));
    for (const m of moves) if (!(await plainInside(dir, m.from)) || !(await plainInside(dir, m.to))) return await drop();
    const current = await readFile(join(dir, SEAL_FILE), 'utf8');
    if (sha(current) === sha(j.sealText)) {
      // The step ended; only the journal and leftovers remain.
      return (await drop(), 'finished');
    }
    if (sha(current) !== j.baseSha256) return await drop();
    const before = current.split('\n').filter((l) => l !== '');
    const after = j.sealText.split('\n').filter((l) => l !== '');
    if (after.length !== before.length + 1 || before.some((l, i) => l !== after[i])) return await drop();
    const last = JSON.parse(after[after.length - 1] as string) as SealLine | null;
    if (last === null || typeof last !== 'object' || last.prev !== sha(before[before.length - 1] as string) || last.seq !== after.length || last.action !== 'locked' || (last.reason !== 'resealed' && last.reason !== 'signing-key')) return await drop();
    const onDisk = new Uint8Array(await readFile(join(dir, CASE_FILE)));
    const nowInfo = JSON.parse(new TextDecoder().decode(onDisk)) as { caseId: string; encrypted?: { signing?: SigningInfo; recipients?: Array<{ id?: string }> } };
    // Every moved file must be one the new line lists with this hash;
    // case.json only in an upgrade of a case that has no signing key yet.
    let caseJson = onDisk;
    for (const m of moves) {
      const placed = await readFile(join(dir, m.to)).catch(() => undefined);
      const staged = await readFile(join(dir, m.from)).catch(() => undefined);
      const data = staged !== undefined && sha(staged) === m.sha256 ? staged : placed !== undefined && sha(placed) === m.sha256 ? placed : undefined;
      if (data === undefined) return await drop();
      if (m.to === CASE_FILE) {
        if (last.reason !== 'signing-key' || nowInfo.encrypted?.signing !== undefined) return await drop();
        caseJson = new Uint8Array(data);
      } else if (last.files?.[m.to] !== m.sha256) return await drop();
    }
    const info = JSON.parse(new TextDecoder().decode(caseJson)) as typeof nowInfo;
    if (nowInfo.encrypted?.signing !== undefined || info.encrypted?.signing !== undefined) {
      const recipients = new Map<string, Uint8Array>();
      for (const r of info.encrypted?.recipients ?? []) if (typeof r.id === 'string' && /^[0-9a-f]{64}$/u.test(r.id)) recipients.set(`${RECIPIENTS}/${r.id}.pub`, new Uint8Array(await readFile(join(dir, RECIPIENTS, `${r.id}.pub`))));
      const check = await checkSignatures(dir, info.caseId, { caseJson, recipients, sealText: j.sealText, stamps: await stampHashes(dir) }, after, fingerprint);
      if (check.state !== 'valid' || check.seq !== after.length) return await drop();
    }
    for (const m of moves) if (await lstat(join(dir, m.from)).then(() => true, () => false)) await rename(join(dir, m.from), join(dir, m.to));
    const tmp = join(dir, `${SEAL_FILE}.${randomUUID()}.tmp`);
    await writeDurable(tmp, j.sealText);
    await rename(tmp, join(dir, SEAL_FILE));
    await rm(join(dir, PENDING_FILE), { force: true });
    return 'finished';
  } catch {
    return drop().catch(() => 'dropped' as const);
  }
}

/** Name of the lock file of an encrypted case. */
const LOCK_FILE = '.lock';
/** A lock older than this is left over from a run that ended abruptly. */
const STALE_LOCK_MS = 15 * 60 * 1000;

/**
 * What: Runs one change of an encrypted case while holding its lock file.
 * Why: Adding a capture, resealing and destroying each rewrite envelopes
 *   and the seal in several steps; two of them at once (for example a
 *   capture device and a reseal on a shared drive) would overwrite each
 *   other's work.
 * Security/quality: The lock is created exclusively (it fails if it
 *   exists) and always removed afterwards. A lock older than 15 minutes is
 *   taken over, so a crash never blocks the case for good. The seal is
 *   still compared before it is replaced, as a second guard.
 */
async function withCaseLockRaw<T>(dir: string, work: () => Promise<T>): Promise<T> {
  const lock = join(dir, LOCK_FILE);
  const body = `${JSON.stringify({ pid: process.pid, at: new Date().toISOString() })}\n`;
  try {
    await writeFile(lock, body, { flag: 'wx', mode: 0o644 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    // Never followed: a link or folder in its place is refused; a stale
    // lock is removed and created anew, exclusively.
    const info = await lstat(lock).catch(() => undefined);
    if (info !== undefined && !info.isFile()) throw new CryptError('broken', `${LOCK_FILE} is not a plain file`);
    const age = info === undefined ? STALE_LOCK_MS : Date.now() - info.mtimeMs;
    if (age < STALE_LOCK_MS) throw new CryptError('broken', 'another run is changing this case right now; please try again in a moment');
    await rm(lock, { force: true });
    await writeFile(lock, body, { flag: 'wx', mode: 0o644 });
  }
  try {
    return await work();
  } finally {
    await rm(lock, { force: true });
  }
}

/** Runs a change under the case lock, after finishing a step cut short. */
async function withCaseLock<T>(dir: string, work: () => Promise<T>): Promise<T> {
  return withCaseLockRaw(dir, async () => {
    await finishPending(dir);
    return work();
  });
}

/**
 * What: Finishes a step a key holder left half done, under the case lock.
 * Why: Opening and checking must see the case whole; they call this first.
 * Security/quality: See finishPending; nothing happens without a journal,
 *   and a case that cannot be locked (read-only medium) is left as it is.
 */
export async function finishInterrupted(dir: string): Promise<'none' | 'finished' | 'dropped'> {
  if (!(await stat(join(dir, PENDING_FILE)).then(() => true, () => false))) return 'none';
  let outcome: 'none' | 'finished' | 'dropped' = 'none';
  await withCaseLockRaw(dir, async () => {
    outcome = await finishPending(dir).catch(() => 'none' as const);
  }).catch(() => undefined);
  return outcome;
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
  const snapshot = await takeSnapshot(dir).catch(() => {
    throw new CryptError('broken', 'case.json, the seal or a recipient file is missing or unreadable');
  });
  const seal = await checkSeal(dir, lists, fingerprint, snapshot);
  if (seal.destroyed !== undefined) throw new CryptError('destroyed', seal.destroyed.at);
  if (seal.structuralOk !== true) throw new CryptError('broken', seal.problem ?? 'seal');
  const sig = seal.signature;
  const info = JSON.parse(new TextDecoder().decode(snapshot.caseJson)) as { caseId: string; encrypted?: { format?: string; signing?: SigningInfo } };
  if (info.encrypted?.format !== FORMAT_V2) throw new CryptError('old-format', dir);
  const opening = await openingKeys(dir, info.caseId, keys, undefined, env);
  const logEnvelope = JSON.parse(await readFile(join(dir, envelopeName(LOG_AGE)), 'utf8')) as Envelope;
  if ((await fileKeyOf(logEnvelope, opening, env).catch(() => undefined)) === undefined) throw new CryptError('wrong-key', dir);
  const lines = snapshot.sealText.split('\n').filter((l) => l !== '');
  const seals = lines.map((l) => JSON.parse(l) as SealLine);
  const last = seals[seals.length - 1] as SealLine;
  const lastFiles = [...seals].reverse().find((x) => x.action === 'locked')?.files ?? {};
  const now = new Date();
  const at = formatIsoWithOffset(now, localOffsetMinutes(now));
  const recipientNames = [...snapshot.recipients.keys()].sort();
  if (sig?.state !== 'none') {
    // Only a case whose signature holds is signed again; nothing is
    // "repaired", as that would bless what someone else changed.
    if (sig?.problem !== undefined) throw new CryptError('signature', sig.problem);
    const record = await trustedSigning(dir, info.caseId, snapshot, opening, fingerprint, env);
    const fp = fingerprintOf(info.caseId, info.encrypted.signing as SigningInfo);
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
  // The own key above is the real guard; a "signing-key" line or a listed
  // key file in the seal also means a key existed. Signature files alone
  // prove nothing (they may be left over from a run cut short).
  if (seals.some((x) => x.reason === 'signing-key' || x.files?.[SIGNING_AGE] !== undefined)) throw new CryptError('state-changed', 'signing key removed from case.json');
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
    const nowSeal = (await readFile(join(dir, SEAL_FILE), 'utf8')).split('\n').filter((l) => l !== '');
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
