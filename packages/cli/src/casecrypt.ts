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
import { verifyTimeStamp } from './timestamp.ts';
import type { TrustedLists } from './trustedlist.ts';
import { openZip } from './zip.ts';

/** Names inside an encrypted case. */
export const SEAL_FILE = 'seal.jsonl';
export const SEAL_STAMPS = 'seal-stamps';
const LOG_AGE = 'log.age';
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
  readonly reason: 'bad-recipient' | 'weak-passphrase' | 'no-key' | 'wrong-key' | 'bad-share' | 'not-encrypted' | 'exists' | 'broken' | 'age-program' | 'destroyed' | 'not-confirmed' | 'old-format' | 'needs-shares' | 'work-left';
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
  readonly reason?: 'appended' | 'resealed';
  /** For "destroyed": the key files that were destroyed (the files listed stay). */
  readonly destroyed?: readonly string[];
  /** For "destroyed": the reason the user gave. */
  readonly note?: string;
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
export async function encryptCase(plain: string, target: string, options: EncryptOptions, lists?: TrustedLists, env: NodeJS.ProcessEnv = process.env): Promise<{ caseId: string; members: number; root: string; files: number; plainShares?: readonly string[]; caseRecipientKind?: PublicRecipient['kind'] }> {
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
    written[CASE_RECIPIENT] = await lockWithKey(new TextEncoder().encode(own.secret), caseKey, true);
  }
  const put = async (name: string, data: Uint8Array): Promise<void> => {
    const { cipher, envelope } = await lockFile(name, data, { ...(caseKey === undefined ? {} : { caseKey }), recipients: options.recipients }, env);
    written[name] = cipher;
    written[envelopeName(name)] = new TextEncoder().encode(`${JSON.stringify(envelope)}\n`);
  };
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
  for (const r of recipients) written[`${RECIPIENTS}/${recipientId(r)}.pub`] = new TextEncoder().encode(`${JSON.stringify(publicFileOf(r))}\n`);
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
  await writeFile(join(target, SEAL_FILE), `${lines.join('\n')}\n`, { flag: 'wx', mode: 0o644 });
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
    },
  };
  await writeFile(join(target, CASE_FILE), `${JSON.stringify(info, null, 2)}\n`, { flag: 'wx', mode: 0o644 });
  return { caseId: state.info.caseId, members: last.members, root: last.root, files: Object.keys(allFiles).length, ...(plainShares.length === 0 ? {} : { plainShares }), ...(caseRecipientKind === undefined ? {} : { caseRecipientKind }) };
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
export async function checkSeal(dir: string, lists?: TrustedLists): Promise<SealCheck> {
  const empty = { events: 0, members: 0, stamps: { valid: 0, invalid: 0 } };
  let text: string;
  try {
    text = await readFile(join(dir, SEAL_FILE), 'utf8');
  } catch {
    return { ...empty, ok: false, problem: `${SEAL_FILE} missing` };
  }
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
  for (const name of await readdir(join(dir, SEAL_STAMPS)).catch(() => [] as string[])) {
    const sealStamp = /^seal-(\d+)\.tsr$/u.exec(name);
    const eventStamp = /^(\d+)\.tsr$/u.exec(name);
    if (sealStamp !== null ? Number(sealStamp[1]) > lines.length : eventStamp !== null ? Number(eventStamp[1]) > events.length : true) {
      return { ...empty, ok: false, problem: `${SEAL_STAMPS}/${name}: time-stamp for a missing seal line` };
    }
  }
  // Encrypted files the seal does not list are reported and never opened.
  const unlisted: string[] = [];
  for (const folder of [ITEMS, LOG_DIR, KEYS]) {
    for (const n of await readdir(join(dir, folder)).catch(() => [] as string[])) if (locked.files[`${folder}/${n}`] === undefined) unlisted.push(`${folder}/${n}`);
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
  return {
    ok: invalid === 0 && unfinished === undefined,
    ...(unfinished === undefined ? {} : { problem: `destruction unfinished; still present: ${unfinished}` }),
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

/** Like openingKeys, but also returns the case's own keys on their own. */
async function openingKeysWithOwn(dir: string, caseId: string, keys: CaseKeys, external?: (data: Uint8Array) => Promise<Uint8Array>, env: NodeJS.ProcessEnv = process.env): Promise<{ opening: OpeningKeys; own: OpeningKeys }> {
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
  if (caseKey !== undefined) {
    const wrapped = await readFile(join(dir, CASE_RECIPIENT)).catch(() => undefined);
    if (wrapped !== undefined) {
      try {
        own = parseSecret(new TextDecoder().decode(await openWithKey(new Uint8Array(wrapped), caseKey)));
      } catch {
        throw new CryptError('wrong-key', 'case key');
      }
    }
  }
  return { opening: joinKeys(own, caseKey === undefined ? {} : { caseKey }, personal), own };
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
export async function openCase(dir: string, target: string, keys: CaseKeys, lists?: TrustedLists): Promise<{ members: number; root: string }> {
  const seal = await checkSeal(dir, lists);
  if (seal.destroyed !== undefined) throw new CryptError('destroyed', seal.destroyed.at);
  if (!seal.ok) throw new CryptError('broken', seal.problem ?? 'seal');
  const info = JSON.parse(await readFile(join(dir, CASE_FILE), 'utf8')) as { caseId: string; encrypted?: { recipients: Array<{ sha256: string }> } };
  if (info.encrypted === undefined) throw new CryptError('not-encrypted', dir);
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
    const opening = await openingKeys(dir, info.caseId, keys, external);
    if (opening.caseKey === undefined && (opening.pqIdentities ?? []).length === 0 && (opening.mceSecretKeys ?? []).length === 0 && external === undefined) throw new CryptError('no-key', dir);
    openFile = async (name) => {
      const envelope = JSON.parse(await readFile(join(dir, envelopeName(name)), 'utf8')) as Envelope;
      if (envelope.file !== name) throw new CryptError('broken', `envelope of ${name}`);
      const fileKey = await fileKeyOf(envelope, opening);
      if (fileKey === undefined) throw new CryptError('wrong-key', dir);
      return openWithKey(new Uint8Array(await readFile(join(dir, name))), fileKey);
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
    openFile = async (name) => {
      const data = new Uint8Array(await readFile(join(dir, name)));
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
    return await openInto(dir, target, info.caseId, openFile, lists);
  } catch (error) {
    // The target was empty before; nothing of a failed opening stays.
    for (const n of await readdir(target).catch(() => [] as string[])) if (!n.startsWith('.')) await rm(join(target, n), { recursive: true, force: true }).catch(() => undefined);
    throw error;
  }
}

/** Second half of openCase: decrypts the listed files into the target. */
async function openInto(dir: string, target: string, caseId: string, openFile: (name: string) => Promise<Uint8Array>, lists?: TrustedLists): Promise<{ members: number; root: string }> {
  const allSeals = (await readFile(join(dir, SEAL_FILE), 'utf8')).split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as SealLine);
  const listed = Object.keys([...allSeals].reverse().find((s) => s.action === 'locked')?.files ?? {});
  // The first lines are in log.age; lines appended later each have a file.
  const logLines = new TextDecoder().decode(await openFile(LOG_AGE)).split('\n').filter((l) => l !== '');
  const later = listed.filter((n) => new RegExp(`^${LOG_DIR}/\\d+\\.age$`, 'u').test(n)).sort((a, b) => Number.parseInt(a.slice(LOG_DIR.length + 1), 10) - Number.parseInt(b.slice(LOG_DIR.length + 1), 10));
  for (const name of later) logLines.push(new TextDecoder().decode(await openFile(name)).trim());
  const log = new TextEncoder().encode(`${logLines.join('\n')}\n`);
  const sealLines = allSeals.filter((s) => s.action === 'event');
  if (logLines.length !== sealLines.length || logLines.some((l, i) => sha(l) !== sealLines[i]?.eventSha256)) throw new CryptError('broken', 'log does not match the seal');
  if (!(await checkCaseLog(logLines.join('\n'), caseId)).ok) throw new CryptError('broken', 'log');
  await writeFile(join(target, CASE_FILE), await openFile(INFO_AGE), { flag: 'wx', mode: 0o644 });
  await writeFile(join(target, CASE_LOG_FILE), log, { flag: 'wx', mode: 0o644 });
  const stamps = await readdir(join(dir, SEAL_STAMPS)).catch(() => [] as string[]);
  if (stamps.length > 0) await cp(join(dir, SEAL_STAMPS), join(target, CASE_STAMP_FOLDER), { recursive: true, errorOnExist: true, force: false });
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
  options: { readonly actor?: string; readonly now?: Date; readonly stamp?: (line: Uint8Array) => Promise<{ readonly response: Uint8Array; readonly genTime: Date } | undefined>; readonly lists?: TrustedLists },
  env: NodeJS.ProcessEnv = process.env,
): Promise<{ event: CaseEvent; stampedAt?: Date; stampFailed?: true }> {
  const seal = await checkSeal(dir, options.lists);
  if (seal.destroyed !== undefined) throw new CryptError('destroyed', seal.destroyed.at);
  if (!seal.ok) throw new CryptError('broken', seal.problem ?? 'seal');
  const info = JSON.parse(await readFile(join(dir, CASE_FILE), 'utf8')) as { caseId: string; encrypted?: { format?: string; recipients: Array<{ id?: string }> } };
  if (info.encrypted === undefined) throw new CryptError('not-encrypted', dir);
  if (info.encrypted.format !== FORMAT_V2) throw new CryptError('broken', 'this encrypted case was made by an older version; open it and encrypt it again to add captures');
  // The public recipients kept in the case are all that is needed.
  const recipients: PublicRecipient[] = [];
  for (const r of info.encrypted.recipients) recipients.push(parseRecipient(await readFile(join(dir, RECIPIENTS, `${r.id ?? ''}.pub`), 'utf8')));
  if (recipients.length === 0) throw new CryptError('no-key', 'this case has no public recipients; captures need the case key');
  const lines = (await readFile(join(dir, SEAL_FILE), 'utf8')).split('\n').filter((l) => l !== '');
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
      await writeFile(join(dir, SEAL_STAMPS, `${event.seq}.tsr`), stamp.response, { flag: 'w', mode: 0o644 });
      stampedAt = stamp.genTime;
    } catch {
      stampFailed = true;
    }
  }
  return { event, ...(stampedAt === undefined ? {} : { stampedAt }), ...(stampFailed ? { stampFailed: true as const } : {}) };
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
async function resealUnlocked(dir: string, keys: CaseKeys, lists?: TrustedLists, env: NodeJS.ProcessEnv = process.env): Promise<{ resealed: number }> {
  const seal = await checkSeal(dir, lists);
  if (seal.destroyed !== undefined) throw new CryptError('destroyed', seal.destroyed.at);
  if (!seal.ok) throw new CryptError('broken', seal.problem ?? 'seal');
  const info = JSON.parse(await readFile(join(dir, CASE_FILE), 'utf8')) as { caseId: string; encrypted?: { format?: string } };
  if (info.encrypted?.format !== FORMAT_V2) throw new CryptError('not-encrypted', 'reseal needs format 2; use case rekey first');
  const { opening, own } = await openingKeysWithOwn(dir, info.caseId, keys, undefined, env);
  if (opening.caseKey === undefined) throw new CryptError('no-key', 'reseal needs the case key (passphrase or shares)');
  const isOwn = async (envelope: Envelope, stanza: Envelope['recipients'][number]): Promise<boolean> =>
    (await fileKeyOf({ schema: envelope.schema, schemaVersion: envelope.schemaVersion, file: envelope.file, recipients: [stanza] }, own, env).catch(() => undefined)) !== undefined;
  const lines = (await readFile(join(dir, SEAL_FILE), 'utf8')).split('\n').filter((l) => l !== '');
  const seals = lines.map((l) => JSON.parse(l) as SealLine);
  const lastLocked = [...seals].reverse().find((x) => x.action === 'locked');
  const files: Record<string, string> = { ...(lastLocked?.files ?? {}) };
  let resealed = 0;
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
    const tmp = join(dir, `${name}.${randomUUID()}.tmp`);
    await writeFile(tmp, data, { flag: 'wx', mode: 0o644 });
    await rename(tmp, join(dir, name));
    files[name] = sha(data);
    resealed += 1;
  }
  if (resealed === 0) return { resealed };
  const last = seals[seals.length - 1] as SealLine;
  const now = new Date();
  const body = { schema: 'print-to-pdf/case-seal' as const, schemaVersion: 1 as const, seq: lines.length + 1, caseId: info.caseId, at: formatIsoWithOffset(now, localOffsetMinutes(now)), action: 'locked' as const, reason: 'resealed' as const, members: last.members, root: last.root, files, prev: sha(lines[lines.length - 1] as string) };
  await replaceSeal(dir, lines, [...lines, sealLine(body)]);
  return { resealed };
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
export async function rekeyCase(dir: string, target: string, keys: CaseKeys, next: EncryptOptions, lists?: TrustedLists, env: NodeJS.ProcessEnv = process.env): Promise<Awaited<ReturnType<typeof encryptCase>>> {
  const staging = await mkdtemp(join(tmpdir(), 'ptp-rekey-'));
  const forget = removeOnSignal(staging);
  try {
    await openCase(dir, join(staging, 'case'), keys, lists);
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
  options: { readonly confirm: string; readonly note?: string; readonly stamp?: (line: Uint8Array) => Promise<{ readonly response: Uint8Array; readonly genTime: Date } | undefined>; readonly lists?: TrustedLists },
  env: NodeJS.ProcessEnv = process.env,
): Promise<{ destroyed: number; seq: number; resumed?: true; stampedAt?: Date; stampFailed?: true }> {
  const info = JSON.parse(await readFile(join(dir, CASE_FILE), 'utf8')) as { caseId: string; encrypted?: { format?: string; shares?: { k: number } } };
  if (info.encrypted === undefined) throw new CryptError('not-encrypted', dir);
  if (info.encrypted.format !== FORMAT_V2) throw new CryptError('old-format', dir);
  if (options.confirm !== info.caseId) throw new CryptError('not-confirmed', info.caseId);
  const seal = await checkSeal(dir, options.lists);
  const text = await readFile(join(dir, SEAL_FILE), 'utf8');
  const lines = text.split('\n').filter((l) => l !== '');
  let seq = lines.length;
  let doomed: string[];
  let resumed = false;
  if (seal.destroyed?.unfinished === true) {
    // Finishing an earlier, cut-short destruction: the authority was proven
    // then and the line is written; only leftovers remain to be removed.
    resumed = true;
    doomed = await leftovers(dir);
  } else {
    if (seal.destroyed !== undefined) throw new CryptError('destroyed', seal.destroyed.at);
    if (!seal.ok) throw new CryptError('broken', seal.problem ?? 'seal');
    const work = (await leftovers(dir)).filter((n) => n.startsWith('.work-'));
    if (work.length > 0) throw new CryptError('work-left', work.join(', '));
    let opening: OpeningKeys;
    if (info.encrypted.shares !== undefined) {
      if ((keys.shares ?? []).length === 0) throw new CryptError('needs-shares', String(info.encrypted.shares.k));
      opening = await openingKeys(dir, info.caseId, { shares: keys.shares ?? [] });
    } else opening = await openingKeys(dir, info.caseId, keys);
    const envelope = JSON.parse(await readFile(join(dir, envelopeName(LOG_AGE)), 'utf8')) as Envelope;
    const fileKey = await fileKeyOf(envelope, opening, env).catch((error: unknown) => {
      if (error instanceof KeyError && error.reason === 'no-mceliece') throw error;
      return undefined;
    });
    if (fileKey === undefined) throw new CryptError('wrong-key', dir);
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
      prev: sha(lines[lines.length - 1] as string),
    });
    const tmp = join(dir, `${SEAL_FILE}.${randomUUID()}.tmp`);
    await writeFile(tmp, `${[...lines, line].join('\n')}\n`, { flag: 'wx', mode: 0o644 });
    // Refuse if another run (for example a keyless capture) changed the
    // seal since it was read; nothing has been destroyed yet.
    if ((await readFile(join(dir, SEAL_FILE), 'utf8')) !== text) {
      await rm(tmp, { force: true });
      throw new CryptError('broken', 'the case changed meanwhile; please try again');
    }
    await rename(tmp, join(dir, SEAL_FILE));
    lines.push(line);
  }
  for (const folder of KEY_FOLDERS) await shred(join(dir, folder));
  for (const n of await readdir(dir)) if (n.startsWith('.work-')) await shred(join(dir, n));
  const result = { destroyed: doomed.length, seq, ...(resumed ? { resumed: true as const } : {}) };
  // The time-stamp is extra evidence; once the line is written, a failure
  // here never hides that the destruction happened.
  if (options.stamp === undefined) return result;
  const stampFile = join(dir, SEAL_STAMPS, `seal-${seq}.tsr`);
  if (await stat(stampFile).then(() => true, () => false)) return result;
  try {
    const got = await options.stamp(new TextEncoder().encode(lines[seq - 1] as string));
    if (got === undefined) return { ...result, stampFailed: true };
    await mkdir(join(dir, SEAL_STAMPS), { recursive: true });
    await writeFile(stampFile, got.response, { flag: 'wx', mode: 0o644 });
    return { ...result, stampedAt: got.genTime };
  } catch {
    return { ...result, stampFailed: true };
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
async function withCaseLock<T>(dir: string, work: () => Promise<T>): Promise<T> {
  const lock = join(dir, LOCK_FILE);
  const body = `${JSON.stringify({ pid: process.pid, at: new Date().toISOString() })}\n`;
  try {
    await writeFile(lock, body, { flag: 'wx', mode: 0o644 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    const age = await stat(lock).then((x) => Date.now() - x.mtimeMs, () => 0);
    if (age < STALE_LOCK_MS) throw new CryptError('broken', 'another run is changing this case right now; please try again in a moment');
    await writeFile(lock, body, { mode: 0o644 });
  }
  try {
    return await work();
  } finally {
    await rm(lock, { force: true });
  }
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
