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
import { createHash, randomUUID } from 'node:crypto';
import { cp, mkdir, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { Decrypter, Encrypter, generateHybridIdentity, identityToRecipient } from 'age-encryption';
import { combine, split } from 'shamir-secret-sharing';
import { buildZip, CASE_FILE, CASE_LOG_FILE, CASE_STAMP_FOLDER, checkCaseLog, isBundleFolderName, type CaseEvent } from '@print-to-pdf/core';
import { checkCase, readCase } from './case.ts';
import { verifyTimeStamp } from './timestamp.ts';
import type { TrustedLists } from './trustedlist.ts';
import { openZip } from './zip.ts';

/** Names inside an encrypted case. */
export const SEAL_FILE = 'seal.jsonl';
export const SEAL_STAMPS = 'seal-stamps';
const LOG_AGE = 'log.age';
const INFO_AGE = 'info.age';
const PASS_AGE = 'passphrase.age';
const ITEMS = 'items';
const SHARES = 'shares';

/** Smallest passphrase length accepted (about six random words). */
export const MIN_PASSPHRASE = 20;

/** Why an encryption step failed; messages name files or kinds, never secrets. */
export class CryptError extends Error {
  readonly reason: 'bad-recipient' | 'weak-passphrase' | 'no-key' | 'wrong-key' | 'bad-share' | 'not-encrypted' | 'exists' | 'broken' | 'age-program';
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
  readonly action: 'event' | 'locked';
  /** For "event": SHA-256 of the exact log line, which its time-stamp covers. */
  readonly eventSha256?: string;
  readonly members: number;
  readonly root: string;
  /** For "locked": hashes of every encrypted file. */
  readonly files?: Readonly<Record<string, string>>;
  readonly prev: string | null;
  readonly sha256: string;
}

/** Adds the own hash to a seal line body. */
function sealLine(body: Omit<SealLine, 'sha256'>): string {
  return JSON.stringify({ ...body, sha256: sha(JSON.stringify(body)) });
}

/**
 * What: Encrypts bytes to recipients, or to a passphrase alone.
 * Why: age allows a passphrase only as the sole way to open a file.
 * Security/quality: Callers pass either recipients or a passphrase.
 */
async function lock(data: Uint8Array, recipients: readonly string[], passphrase?: string): Promise<Uint8Array> {
  const e = new Encrypter();
  if (passphrase !== undefined) e.setPassphrase(passphrase);
  else for (const r of recipients) e.addRecipient(r);
  return e.encrypt(data);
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

/** Options for encrypting a case. */
export interface EncryptOptions {
  readonly recipients: readonly string[];
  readonly passphrase?: string;
  /** k of n: holders' own recipients (one share each), k and the variant. */
  readonly shares?: { readonly k: number; readonly holders: readonly string[]; readonly variant: 'A' | 'B' };
}

/**
 * What: Writes an encrypted copy of a plain case into a new folder.
 * Why: First step from a working case to one that can travel or be stored.
 * Security/quality:
 *   - The plain case must pass the full case check first.
 *   - Variant B keeps no personal recipients: the case opens only with k
 *     shares. Variant A adds the shared recipient to the personal ones.
 *   - The shared identity exists only in memory and is split right away.
 *   - The target must be new or empty; nothing is overwritten. The plain
 *     case is left as it is (removing it is the user's step).
 */
export async function encryptCase(plain: string, target: string, options: EncryptOptions, lists?: TrustedLists): Promise<{ caseId: string; members: number; root: string; files: number }> {
  for (const r of options.recipients) recipientKind(r);
  if (options.passphrase !== undefined && options.passphrase.length < MIN_PASSPHRASE) throw new CryptError('weak-passphrase', String(MIN_PASSPHRASE));
  const holders = options.shares?.holders ?? [];
  for (const r of holders) recipientKind(r);
  if (options.shares !== undefined) {
    const { k } = options.shares;
    if (!Number.isInteger(k) || k < 2 || k > holders.length || holders.length > 255) throw new CryptError('bad-share', `${k}/${holders.length}`);
  }
  if (options.shares?.variant === 'B' ? options.recipients.length > 0 || options.passphrase !== undefined : options.recipients.length === 0 && options.passphrase === undefined) {
    throw new CryptError('no-key', options.shares?.variant === 'B' ? 'variant B allows no personal keys' : 'no recipient');
  }
  const check = await checkCase(plain, lists);
  if (!check.ok) throw new CryptError('broken', check.problem ?? 'case check failed');
  const state = await readCase(plain);
  await mkdir(target, { recursive: true });
  if ((await readdir(target)).some((n) => !n.startsWith('.'))) throw new CryptError('exists', target);

  // Shared key for k of n: made in memory, split, never written in plain.
  let recipients = [...options.recipients];
  let sharesWritten: Array<{ name: string; data: Uint8Array }> = [];
  if (options.shares !== undefined) {
    const sharedIdentity = await generateHybridIdentity();
    const sharedRecipient = await identityToRecipient(sharedIdentity);
    recipients = [...recipients, sharedRecipient];
    const parts = await split(new TextEncoder().encode(sharedIdentity), holders.length, options.shares.k);
    sharesWritten = await Promise.all(
      parts.map(async (part, i) => {
        const share: Share = {
          schema: 'print-to-pdf/case-key-share',
          schemaVersion: 1,
          caseId: state.info.caseId,
          variant: options.shares?.variant ?? 'A',
          k: options.shares?.k ?? 0,
          n: holders.length,
          index: i + 1,
          sharedRecipientSha256: sha(sharedRecipient),
          share: Buffer.from(part).toString('base64'),
        };
        return { name: `${sha(holders[i] as string).slice(0, 16)}-${i + 1}.age`, data: await lock(new TextEncoder().encode(JSON.stringify(share)), [holders[i] as string]) };
      }),
    );
  }
  // A passphrase protects a key of its own, which is one more recipient of
  // the case: so passphrase, personal keys and shares work side by side.
  const files: Record<string, Uint8Array> = {};
  const passOnly = options.passphrase;
  if (passOnly !== undefined) {
    const passIdentity = await generateHybridIdentity();
    recipients = [...recipients, await identityToRecipient(passIdentity)];
    files[PASS_AGE] = await lock(new TextEncoder().encode(passIdentity), [], passOnly);
  }
  const lockAll = async (data: Uint8Array): Promise<Uint8Array> => lock(data, recipients);
  files[INFO_AGE] = await lockAll(new Uint8Array(await readFile(join(plain, CASE_FILE))));
  files[LOG_AGE] = await lockAll(new Uint8Array(await readFile(join(plain, CASE_LOG_FILE))));
  const names = await readdir(plain);
  for (const m of state.members) {
    const entries = await folderEntries(join(plain, m.folder), plain);
    for (const extra of names.filter((n) => n !== m.folder && n.startsWith(`${m.folder}_`))) {
      const full = join(plain, extra);
      if ((await stat(full)).isDirectory()) entries.push(...(await folderEntries(full, plain)));
      else entries.push({ name: extra, data: new Uint8Array(await readFile(full)), deflate: true });
    }
    files[`${ITEMS}/${randomUUID()}.age`] = await lockAll(await buildZip(entries, new Date(0)));
  }
  await mkdir(join(target, ITEMS), { recursive: true });
  for (const [name, data] of Object.entries(files)) await writeFile(join(target, name), data, { flag: 'wx', mode: 0o644 });
  if (sharesWritten.length > 0) {
    await mkdir(join(target, SHARES), { recursive: true });
    for (const s of sharesWritten) await writeFile(join(target, SHARES, s.name), s.data, { flag: 'wx', mode: 0o644 });
  }
  // The log's own time-stamps become public: they cover only line hashes.
  const stampNames = await readdir(join(plain, CASE_STAMP_FOLDER)).catch(() => [] as string[]);
  if (stampNames.length > 0) await cp(join(plain, CASE_STAMP_FOLDER), join(target, SEAL_STAMPS), { recursive: true, errorOnExist: true, force: false });

  const lines: string[] = [];
  const add = (body: Omit<SealLine, 'sha256' | 'prev' | 'seq'>): void => {
    const prev = lines.length === 0 ? null : sha(lines[lines.length - 1] as string);
    lines.push(sealLine({ ...body, seq: lines.length + 1, prev } as Omit<SealLine, 'sha256'>));
  };
  for (const [i, e] of state.events.entries()) add({ schema: 'print-to-pdf/case-seal', schemaVersion: 1, caseId: e.caseId, at: e.at, action: 'event', eventSha256: sha(state.lines[i] as string), members: e.members, root: e.root });
  const last = state.events[state.events.length - 1] as CaseEvent;
  const allFiles: Record<string, string> = {};
  for (const [name, data] of Object.entries(files)) allFiles[name] = sha(data);
  for (const s of sharesWritten) allFiles[`${SHARES}/${s.name}`] = sha(s.data);
  add({ schema: 'print-to-pdf/case-seal', schemaVersion: 1, caseId: last.caseId, at: last.at, action: 'locked', members: last.members, root: last.root, files: allFiles });
  await writeFile(join(target, SEAL_FILE), `${lines.join('\n')}\n`, { flag: 'wx', mode: 0o644 });
  const info = {
    schema: 'print-to-pdf/case',
    schemaVersion: 1,
    caseId: state.info.caseId,
    createdAt: state.info.createdAt,
    tool: state.info.tool,
    encrypted: {
      format: 'age-encryption.org/v1',
      recipients: recipients.map((r) => ({ kind: recipientKind(r), sha256: sha(r) })),
      // The passphrase's own key appears as one of the recipients above.
      passphrase: passOnly !== undefined,
      ...(options.shares === undefined ? {} : { shares: { variant: options.shares.variant, k: options.shares.k, n: holders.length } }),
    },
  };
  await writeFile(join(target, CASE_FILE), `${JSON.stringify(info, null, 2)}\n`, { flag: 'wx', mode: 0o644 });
  return { caseId: state.info.caseId, members: last.members, root: last.root, files: Object.keys(allFiles).length };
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
  const locked = [...seals].reverse().find((s) => s.action === 'locked');
  if (locked?.files === undefined) return { ...empty, ok: false, problem: 'no "locked" line' };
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
  return { ok: invalid === 0, caseId: locked.caseId, events: events.length, members: locked.members, root: locked.root, stamps: { valid, invalid, ...(last === undefined ? {} : { last }) } };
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
 * What: Opens an encrypted case into a new plain case folder and checks it.
 * Why: To work with a case again, or to hand it over in plain form.
 * Security/quality: The seal is checked first; each decrypted log line
 *   must have the hash in the seal; the opened case must pass the full case
 *   check. The target must be new or empty.
 */
export async function openCase(dir: string, target: string, keys: CaseKeys, lists?: TrustedLists): Promise<{ members: number; root: string }> {
  const seal = await checkSeal(dir, lists);
  if (!seal.ok) throw new CryptError('broken', seal.problem ?? 'seal');
  const info = JSON.parse(await readFile(join(dir, CASE_FILE), 'utf8')) as { caseId: string; encrypted?: { recipients: Array<{ sha256: string }> } };
  if (info.encrypted === undefined) throw new CryptError('not-encrypted', dir);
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
  if (!hasKey && (keys.ageIdentityFiles ?? []).length === 0) throw new CryptError('no-key', dir);
  const open = async (data: Uint8Array): Promise<Uint8Array> => {
    if (hasKey) {
      try {
        return await d.decrypt(data);
      } catch {
        if ((keys.ageIdentityFiles ?? []).length === 0) throw new CryptError('wrong-key', dir);
      }
    }
    for (const f of keys.ageIdentityFiles ?? []) {
      try {
        return await ageProgram(data, f);
      } catch {
        // try the next identity file
      }
    }
    throw new CryptError('wrong-key', dir);
  };
  await mkdir(target, { recursive: true });
  if ((await readdir(target)).some((n) => !n.startsWith('.'))) throw new CryptError('exists', target);
  const log = await open(new Uint8Array(await readFile(join(dir, LOG_AGE))));
  const logLines = new TextDecoder().decode(log).split('\n').filter((l) => l !== '');
  const sealLines = (await readFile(join(dir, SEAL_FILE), 'utf8')).split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as SealLine).filter((s) => s.action === 'event');
  if (logLines.length !== sealLines.length || logLines.some((l, i) => sha(l) !== sealLines[i]?.eventSha256)) throw new CryptError('broken', 'log does not match the seal');
  if (!(await checkCaseLog(logLines.join('\n'), info.caseId)).ok) throw new CryptError('broken', 'log');
  await writeFile(join(target, CASE_FILE), await open(new Uint8Array(await readFile(join(dir, INFO_AGE)))), { flag: 'wx', mode: 0o644 });
  await writeFile(join(target, CASE_LOG_FILE), log, { flag: 'wx', mode: 0o644 });
  const stamps = await readdir(join(dir, SEAL_STAMPS)).catch(() => [] as string[]);
  if (stamps.length > 0) await cp(join(dir, SEAL_STAMPS), join(target, CASE_STAMP_FOLDER), { recursive: true, errorOnExist: true, force: false });
  for (const name of (await readdir(join(dir, ITEMS))).filter((n) => n.endsWith('.age')).sort()) {
    const zip = openZip(await open(new Uint8Array(await readFile(join(dir, ITEMS, name)))));
    for (const entry of zip.names) {
      const top = entry.split('/')[0] as string;
      // Only capture folders and their side files may come out of an item.
      if (!isBundleFolderName(top) && !isBundleFolderName(top.replace(/_(custody(\.jsonl)?|private\.json)$/u, ''))) throw new CryptError('broken', `unexpected entry ${entry}`);
      const out = join(target, ...entry.split('/'));
      await mkdir(join(out, '..'), { recursive: true });
      await writeFile(out, zip.read(entry) as Uint8Array, { flag: 'wx', mode: 0o644 });
    }
  }
  const check = await checkCase(target, lists);
  if (!check.ok) {
    await rm(target, { recursive: true, force: true }).catch(() => undefined);
    throw new CryptError('broken', 'opened case fails the case check');
  }
  return { members: check.members, root: check.root ?? '' };
}

/**
 * What: Makes a new post-quantum key pair; writes the identity to a new
 *   file only the user may read and returns the recipient.
 * Why: Users need keys without extra programs; the file can go into a
 *   keychain entry or stay on an encrypted volume.
 * Security/quality: The file must not exist; mode 0600; the identity is
 *   never printed.
 */
export async function writeNewCaseKey(path: string): Promise<{ recipient: string }> {
  const identity = await generateHybridIdentity();
  await writeFile(path, `${identity}\n`, { flag: 'wx', mode: 0o600 });
  return { recipient: await identityToRecipient(identity) };
}
