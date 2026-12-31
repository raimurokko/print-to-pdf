/**
 * What: Signs and checks the public state of an encrypted case file with a
 *   hash-based signature (SLH-DSA-SHA2-128s, FIPS 205), gives each case a
 *   short fingerprint, and lets capture devices pin that fingerprint.
 * Why: The public part of an encrypted case (case.json, recipients, seal,
 *   time-stamps) is otherwise protected only by a hash chain anyone can
 *   recompute. Whoever could write to the storage could then redirect
 *   future captures made without a key, roll the case back or forge seal
 *   lines. A device that captures holds no key, so it needs something it
 *   can check without a secret: a signature under a key whose fingerprint
 *   it knows.
 * Security/quality:
 *   - SLH-DSA rests on hash functions only, no lattices; 128-bit level, as
 *     the data itself. The implementation (@noble/post-quantum) has not
 *     been audited independently; the guide says so.
 *   - The signed statement names the exact bytes of case.json, of every
 *     recipient file case.json names, of every time-stamp file and of the
 *     last covered seal line. Lines after the newest signature are allowed
 *     only in the exact shape a capture without a key writes.
 *   - Trust comes from outside the folder: the fingerprint, passed on
 *     another channel, for everyone; for key holders also the case key,
 *     which no attacker without a key can use to wrap a forged signing key.
 *   - The encrypted signing key carries the recipient list it was made
 *     for, so key holders can tell a changed list before they sign.
 */

import { createHash, randomUUID } from 'node:crypto';
import { mkdir, readdir, readFile, rename, rm, stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { slh_dsa_sha2_128s as slh } from '@noble/post-quantum/slh-dsa.js';
import { envelopeName, FORMAT_V1, FORMAT_V2, LOG_SIGNATURES_AGE, SIGNING_AGE } from './caseformat.ts';
import { syncFolder, writeDurable } from './durable.ts';
import { freeLock, type LockFs, NODE_LOCK_FS, takeLock, whileBusy } from './filelock.ts';
import { readPlainFile } from './plainfile.ts';

/** Name of the signature method, as written into case.json. */
export const SIGNING_ALG = 'slh-dsa-sha2-128s';
/** Folder of the signed statements inside an encrypted case. */
export const SIGNATURES = 'signatures';

/** Public signing data kept in case.json. */
export interface SigningInfo {
  readonly alg: typeof SIGNING_ALG;
  /** Base64 of the 32-byte public key. */
  readonly publicKey: string;
}

/** A file named in a statement, with the SHA-256 of its bytes. */
export interface FileHash {
  readonly file: string;
  readonly sha256: string;
}

/** What a signature confirms about a case at one moment. */
export interface CaseStatement {
  readonly schema: 'print-to-pdf/case-statement';
  readonly schemaVersion: 1;
  readonly caseId: string;
  /** Number of seal lines the statement covers. */
  readonly seq: number;
  /** SHA-256 of the last covered seal line. */
  readonly sealLineSha256: string;
  /** SHA-256 of the exact bytes of case.json. */
  readonly caseJsonSha256: string;
  /** The recipient files case.json names, sorted by name. */
  readonly recipients: readonly FileHash[];
  /** Every time-stamp file of the seal at that moment, sorted by name. */
  readonly stamps: readonly FileHash[];
  readonly at: string;
}

/** A signed statement as stored in signatures/<seq>.json. */
export interface SignedStatement {
  readonly statement: CaseStatement;
  /** Base64 of the SLH-DSA signature over the statement's JSON text. */
  readonly signature: string;
  /** The exact JSON text that was signed. */
  readonly signed: string;
}

/**
 * The encrypted content of casekey/signing.age: the secret key and the
 * recipient list it was made for.
 */
export interface SigningSecret {
  readonly schema: 'print-to-pdf/case-signing-key';
  readonly schemaVersion: 1;
  readonly caseId: string;
  readonly publicKey: string;
  readonly secretKey: string;
  readonly recipients: readonly FileHash[];
  /** SHA-256 of case.json as the key holder wrote it. */
  readonly caseJsonSha256: string;
}

/**
 * The public part of a case read once into memory: case.json, the
 * recipient files it names, and the seal.
 */
export interface Snapshot {
  readonly caseJson: Uint8Array;
  readonly recipients: ReadonlyMap<string, Uint8Array>;
  readonly sealText: string;
  /** Hashes of the time-stamp files, sorted by name. */
  readonly stamps: readonly FileHash[];
}

/**
 * Names in seal-stamps/ that are time-stamps; anything else is ignored.
 * Covers seal stamps, each event's main stamp, further authorities' stamps
 * ("<seq>.2.tsr" to "<seq>.9.tsr") and stamps added later ("<seq>.late.tsr"),
 * so every one of them is signed, checked and carried over on opening.
 */
export const STAMP_NAME = /^seal-\d+\.tsr$|^\d+(\.[2-9]|\.late)?\.tsr$/u;

const sha = (data: string | Uint8Array): string => createHash('sha256').update(data).digest('hex');
const b64 = (data: Uint8Array): string => Buffer.from(data).toString('base64');
const unb64 = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, 'base64'));

/**
 * What: Makes a new signing key pair.
 * Why: Each encrypted case gets its own key when it is made or upgraded.
 * Security/quality: Randomness from the system (through the library); the
 *   secret half is returned as Base64 text and only ever written encrypted.
 */
export function newSigningKey(): { publicKey: string; secretKey: string } {
  const keys = slh.keygen();
  return { publicKey: b64(keys.publicKey), secretKey: b64(keys.secretKey) };
}

/**
 * What: The public key that belongs to a secret signing key, after the
 *   whole key was derived again from its seeds.
 * Why: A key holder must see that the secret they opened is a real key
 *   for the public key the case names, not a record someone put together
 *   (the public key is stored inside the secret and could be copied).
 * Security/quality: FIPS 205 derives the whole key from its first 48
 *   bytes; a secret that does not derive back to itself is refused
 *   (undefined).
 */
export function publicKeyOfSecret(secretKey: string): string | undefined {
  const bytes = unb64(secretKey);
  if (bytes.length !== 64) return undefined;
  const again = slh.keygen(bytes.slice(0, 48));
  return Buffer.from(again.secretKey).equals(Buffer.from(bytes)) ? b64(again.publicKey) : undefined;
}

/**
 * What: RFC 4648 Base32 without padding, lower case.
 * Why: Fingerprints must be easy to read aloud and to type from paper.
 * Security/quality: Plain encoding; no secret is involved.
 */
export function base32(data: Uint8Array): string {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of data) {
    value = ((value << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

/**
 * What: The fingerprint of a case: its identifier and signing key, hashed
 *   and written as 8 groups of 4 letters or digits (160 bits).
 * Why: Short enough to read out over the phone or copy from paper, long
 *   enough that nobody can make a second key with the same fingerprint.
 * Security/quality: Domain-separated SHA-256; compared as text.
 */
export function fingerprintOf(caseId: string, signing: SigningInfo): string {
  const digest = createHash('sha256').update(`print-to-pdf/case-fingerprint\n${caseId}\n${signing.alg}\n${signing.publicKey}`).digest();
  const text = base32(new Uint8Array(digest)).slice(0, 32);
  return `ptp-fp1-${text.match(/.{4}/gu)?.join('-') ?? text}`;
}

/**
 * What: Brings a fingerprint the user typed into the form the tool prints.
 * Why: People copy fingerprints from paper or a phone call, with other
 *   case, spaces or missing dashes.
 * Security/quality: Only case, spaces and dashes are tolerated; every
 *   letter and digit stays and the comparison afterwards is exact.
 */
export function normaliseFingerprint(text: string): string {
  const core = text.toLowerCase().replace(/[\s-]/gu, '').replace(/^ptpfp1/u, '');
  return `ptp-fp1-${core.match(/.{1,4}/gu)?.join('-') ?? core}`;
}

/**
 * What: Reads the public part of a case once into memory.
 * Why: What is checked must be exactly what is then used, for example the
 *   recipients a capture is encrypted to; reading twice would let someone
 *   swap a file in between.
 * Security/quality: Only recipient files that case.json names are read
 *   (other files there, such as system files on a stick, are ignored);
 *   a name that is not a plain file name is refused. Only the first format
 *   knows no recipient files, so only for exactly its name none are asked
 *   for (the seal check then refuses every sign of the second format); an
 *   unknown or missing format is an error.
 */
export async function takeSnapshot(dir: string): Promise<Snapshot> {
  const caseJson = await readPlainFile(join(dir, 'case.json'));
  const info = JSON.parse(new TextDecoder().decode(caseJson)) as { encrypted?: { format?: unknown; recipients?: Array<{ id?: unknown }> } };
  const format = info.encrypted?.format;
  if (info.encrypted !== undefined && format !== FORMAT_V1 && format !== FORMAT_V2) throw new Error('unknown format in case.json');
  const recipients = new Map<string, Uint8Array>();
  for (const r of format === FORMAT_V1 ? [] : (info.encrypted?.recipients ?? [])) {
    if (typeof r.id !== 'string' || !/^[0-9a-f]{64}$/u.test(r.id)) throw new Error('bad recipient id in case.json');
    recipients.set(`recipients/${r.id}.pub`, new Uint8Array(await readFile(join(dir, 'recipients', `${r.id}.pub`))));
  }
  const sealText = await readFile(join(dir, 'seal.jsonl'), 'utf8');
  return { caseJson, recipients, sealText, stamps: await stampHashes(dir) };
}

/**
 * What: Tells whether two snapshots show the same public state.
 * Why: Key holders check the case, open it (which takes a while), and must
 *   then sign exactly what they checked; a change in between is refused.
 * Security/quality: Compares every byte that a statement covers.
 */
export function sameSnapshot(a: Snapshot, b: Snapshot): boolean {
  return a.sealText === b.sealText && sha(a.caseJson) === sha(b.caseJson) && JSON.stringify(recipientHashes(a)) === JSON.stringify(recipientHashes(b)) && JSON.stringify(a.stamps) === JSON.stringify(b.stamps);
}

/** Hashes of the recipient files of a snapshot, sorted by name. */
export function recipientHashes(snapshot: Snapshot): FileHash[] {
  return [...snapshot.recipients.entries()].map(([file, data]) => ({ file, sha256: sha(data) })).sort((a, b) => (a.file < b.file ? -1 : 1));
}

/**
 * What: Hashes of the time-stamp files of the seal.
 * Why: Time-stamps prove when captures were made; the statement keeps
 *   them, so deleting or swapping one after a signature is found.
 * Security/quality: Plain files with time-stamp names only, sorted by
 *   name; system files (".DS_Store", "._1.tsr" on sticks) are ignored.
 */
export async function stampHashes(dir: string): Promise<FileHash[]> {
  const out: FileHash[] = [];
  for (const n of (await readdir(join(dir, 'seal-stamps')).catch(() => [] as string[])).sort()) {
    if (!STAMP_NAME.test(n)) continue;
    const full = join(dir, 'seal-stamps', n);
    if (!(await stat(full)).isFile()) continue;
    out.push({ file: `seal-stamps/${n}`, sha256: sha(new Uint8Array(await readFile(full))) });
  }
  return out;
}

/**
 * What: Builds the statement for a given public state.
 * Why: Signing and checking must look at exactly the same things.
 * Security/quality: Pure function of its inputs.
 */
export function statementOf(caseId: string, snapshot: Snapshot, sealLines: readonly string[], at: string, stamps: readonly FileHash[] = snapshot.stamps): CaseStatement {
  return {
    schema: 'print-to-pdf/case-statement',
    schemaVersion: 1,
    caseId,
    seq: sealLines.length,
    sealLineSha256: sha(sealLines[sealLines.length - 1] ?? ''),
    caseJsonSha256: sha(snapshot.caseJson),
    recipients: recipientHashes(snapshot),
    stamps,
    at,
  };
}

/**
 * What: Signs a public state and stores it as signatures/<seq>.json.
 * Why: Called by every step a key holder takes (encrypt, reseal, sign,
 *   destroy). Callers sign the new state before they put the new seal in
 *   place: a signature for a line that is not there yet is ignored, so a
 *   step cut short never leaves an unsigned line.
 * Security/quality: New file and rename; signing twice is harmless.
 */
export async function signState(dir: string, statement: CaseStatement, secretKey: string): Promise<SignedStatement> {
  const record = signStatement(statement, secretKey);
  await storeStatement(dir, record);
  return record;
}

/**
 * What: Signs a public state without storing anything.
 * Why: Signing takes seconds; a step can be signed before a lock is taken
 *   and then only be written under it.
 * Security/quality: Pure apart from the time it takes; the statement names
 *   the exact state, so the signature fits no other one.
 */
export function signStatement(statement: CaseStatement, secretKey: string): SignedStatement {
  const signed = JSON.stringify(statement);
  const signature = b64(slh.sign(new TextEncoder().encode(signed), unb64(secretKey)));
  return { statement, signature, signed };
}

/** The content of the file that holds a signed statement. */
export const statementText = (record: SignedStatement): string => `${JSON.stringify(record)}\n`;

/**
 * What: Stores a signed statement as signatures/<seq>.json.
 * Why: The other half of signState (see there).
 * Security/quality: New file with a name nobody can guess, then a rename,
 *   so no link is followed and no half a file is ever read. Flushed to the
 *   disk, as a line must never survive a power cut without its signature.
 */
export async function storeStatement(dir: string, record: SignedStatement): Promise<void> {
  const { statement } = record;
  await mkdir(join(dir, SIGNATURES), { recursive: true });
  const file = join(dir, SIGNATURES, `${statement.seq}.json`);
  // A new, unguessable name created exclusively, so a link someone placed
  // in the folder is never followed.
  const tmp = `${file}.${randomUUID()}.tmp`;
  try {
    await writeDurable(tmp, statementText(record));
    await rename(tmp, file);
  } catch (error) {
    await rm(tmp, { force: true }).catch(() => undefined);
    throw error;
  }
  await syncFolder(join(dir, SIGNATURES));
}

/**
 * What: Hashes of the stored statements, sorted by name.
 * Why: A step prepared on one state may only be written while nobody else
 *   has signed anything meanwhile, even a line of the same number.
 * Security/quality: Statement names only; a statement that cannot be read
 *   throws, so it never counts as unchanged.
 */
export async function statementHashes(dir: string): Promise<FileHash[]> {
  const names = await readdir(join(dir, SIGNATURES)).catch((error: unknown) => {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [] as string[];
    throw error;
  });
  const out: FileHash[] = [];
  for (const n of names.sort()) if (/^[0-9]+\.json$/u.test(n)) out.push({ file: `${SIGNATURES}/${n}`, sha256: sha(new Uint8Array(await readFile(join(dir, SIGNATURES, n)))) });
  return out;
}

/** Why a signature check failed (each has a German and an English text). */
export type SignatureProblem =
  | 'no-signing'
  | 'signatures-missing'
  | 'fingerprint-mismatch'
  | 'bad-key'
  | 'signature-invalid'
  | 'rolled-back'
  | 'case-json-changed'
  | 'recipients-changed'
  | 'stamps-changed'
  | 'unsigned-line'
  | 'signing-key-swapped'
  | 'signing-removed';

/** Result of checking the signatures of a case. */
export interface SignatureCheck {
  /**
   * "none": no signing key in case.json and no sign there ever was one
   * (older case); "valid": the newest
   * signature covers this state; "invalid": see problem.
   */
  readonly state: 'none' | 'valid' | 'invalid';
  readonly fingerprint?: string;
  /** Seal lines covered by the newest valid signature. */
  readonly seq?: number;
  /** Captures added without a key after it. */
  readonly unsignedCaptures?: number;
  /** Set when an expected fingerprint was given: whether it matched. */
  readonly matches?: boolean;
  readonly problem?: SignatureProblem;
  /** Detail for the problem (a file or line), not translated. */
  readonly detail?: string;
}

/** A seal line as far as this module needs it. */
interface Line {
  readonly seq: number;
  readonly action?: string;
  readonly change?: string;
  readonly reason?: string;
  readonly members?: number;
  readonly root?: string;
  readonly files?: Readonly<Record<string, string>>;
}

/**
 * What: Checks that the lines after a signature are exactly what captures
 *   without a key write: pairs of an "event" line that adds one capture
 *   and a "locked" line with the reason "appended" that keeps every
 *   earlier file as it was and adds exactly the new log line, one item and
 *   their two envelopes.
 * Why: Anything else (dropping a file, a new count or root, a destruction
 *   or reseal line) needs a key holder's signature.
 * Security/quality: Returns the number of captures, or the first line that
 *   does not fit.
 */
function keylessTail(signed: Line, eventsBefore: number, tail: readonly Line[]): { captures: number } | { bad: number } {
  let files = signed.files ?? {};
  let members = signed.members ?? 0;
  let captures = 0;
  // Log files are numbered by case event, not by seal line.
  let eventNumber = eventsBefore;
  for (let i = 0; i < tail.length; i += 2) {
    const event = tail[i] as Line;
    const locked = tail[i + 1];
    if (event.action !== 'event' || event.change !== 'added' || event.members !== members + 1) return { bad: event.seq };
    if (locked === undefined || locked.action !== 'locked' || locked.reason !== 'appended' || locked.members !== event.members || locked.root !== event.root || locked.files === undefined) return { bad: locked?.seq ?? event.seq };
    const next = locked.files;
    for (const [name, hash] of Object.entries(files)) if (next[name] !== hash) return { bad: locked.seq };
    const added = Object.keys(next).filter((n) => files[n] === undefined).sort();
    eventNumber += 1;
    const log = `log/${eventNumber}.age`;
    const item = added.find((n) => /^items\/[0-9a-f-]{36}\.age$/u.test(n));
    if (item === undefined) return { bad: locked.seq };
    const expected = [`keys/${item.replace('/', '__')}.json`, `keys/log__${eventNumber}.age.json`, item, log].sort();
    if (JSON.stringify(added) !== JSON.stringify(expected)) return { bad: locked.seq };
    files = next;
    members = event.members ?? members;
    captures += 1;
  }
  return { captures };
}

/**
 * What: Looks in the seal for signs that an encrypted case once had a
 *   signing key: a line with a reason only a signed case writes
 *   ("signing-key", "confirmed", "event"), a line that lists the encrypted
 *   signing key, the locked device signatures or an envelope of these, or
 *   a line with a device findings or chain stamp count. Returns the first
 *   sign found, or undefined.
 * Why: None of these exists in a case made before signing keys existed;
 *   each was written under a signature (the two counts are written only
 *   when a case is encrypted, and every case encrypted since they exist
 *   gets a signing key). Used by the signature check and
 *   before an older case is given a signing key.
 * Security/quality: Pure; lines that do not parse are left to the hash
 *   chain check.
 */
export function sealSigningTrace(sealLines: readonly string[]): string | undefined {
  for (const [i, text] of sealLines.entries()) {
    let line: { reason?: unknown; files?: unknown; deviceFindings?: unknown; chainInvalid?: unknown } | null;
    try {
      line = JSON.parse(text) as typeof line;
    } catch {
      continue;
    }
    if (line === null || typeof line !== 'object') continue;
    if (line.reason === 'signing-key' || line.reason === 'confirmed' || line.reason === 'event') return `seal line ${i + 1}: reason ${line.reason}`;
    if (line.deviceFindings !== undefined) return `seal line ${i + 1}: deviceFindings`;
    if (line.chainInvalid !== undefined) return `seal line ${i + 1}: chainInvalid`;
    const files = line.files !== null && typeof line.files === 'object' ? (line.files as Record<string, unknown>) : {};
    for (const name of [SIGNING_AGE, envelopeName(SIGNING_AGE), LOG_SIGNATURES_AGE, envelopeName(LOG_SIGNATURES_AGE)]) if (Object.hasOwn(files, name)) return `seal line ${i + 1}: ${name}`;
  }
  return undefined;
}

/**
 * What: Looks for signs that an encrypted case once had a signing key,
 *   although its case.json names none: the signs in the seal (see
 *   sealSigningTrace), a signature statement of this case for a seal line
 *   that exists, or the encrypted signing key or its envelope on disk.
 *   Returns the first sign found, or undefined.
 * Why: A case that was signed must never pass as an older, unsigned one.
 * Security/quality: Read-only; statement files are only parsed, not
 *   verified (there is no key to verify them with), and they count even
 *   when the line they name was rewritten since. A statement for a line
 *   that is not in the seal is ignored: a run cut short may leave one.
 *   Only when statements or key files are the sole signs (adding a key
 *   that was cut short leaves both) may a key holder still add a key
 *   (signCase), where the case's own key record, readable only with the
 *   case key, decides.
 */
export async function signingTrace(dir: string, caseId: string, sealLines: readonly string[]): Promise<string | undefined> {
  const inSeal = sealSigningTrace(sealLines);
  if (inSeal !== undefined) return inSeal;
  for (const name of (await readdir(join(dir, SIGNATURES)).catch(() => [] as string[])).sort()) {
    const n = Number(/^([1-9][0-9]{0,8})\.json$/u.exec(name)?.[1] ?? 0);
    if (n < 1 || n > sealLines.length) continue;
    const statement = await readFile(join(dir, SIGNATURES, name), 'utf8')
      .then((t) => {
        const record = JSON.parse(t) as { signed?: unknown };
        return typeof record.signed === 'string' ? (JSON.parse(record.signed) as Partial<CaseStatement>) : undefined;
      })
      .catch(() => undefined);
    if (statement?.schema === 'print-to-pdf/case-statement' && statement.caseId === caseId && statement.seq === n) return `${SIGNATURES}/${name}`;
  }
  for (const name of [SIGNING_AGE, envelopeName(SIGNING_AGE)]) if (await stat(join(dir, name)).then(() => true, () => false)) return name;
  return undefined;
}

/**
 * What: Checks the newest signature of a case against a snapshot of its
 *   public part and the time-stamp files on disk.
 * Why: Used by the seal check, before every capture without a key and
 *   before a key holder signs again.
 * Security/quality:
 *   - A case that names a signing key must have a valid signature; a
 *     missing one counts as a problem (it is never legitimate).
 *   - The newest signature for a line that exists is used; signatures for
 *     lines not (yet) in the seal belong to a step cut short and are
 *     ignored. Whether newer lines were cut off is the pin's job.
 *   - The covered line must be in the chain at its place; case.json, the
 *     recipient files and every time-stamp file of that moment must be
 *     unchanged; later lines must be captures without a key only.
 *   - With an expected fingerprint, the key must match it.
 */
export async function checkSignatures(dir: string, caseId: string, snapshot: Snapshot, sealLines: readonly string[], expected?: string): Promise<SignatureCheck> {
  const info = JSON.parse(new TextDecoder().decode(snapshot.caseJson)) as { encrypted?: { signing?: SigningInfo } };
  const signing = info.encrypted?.signing;
  if (signing === undefined) {
    if (expected !== undefined) return { state: 'invalid', matches: false, problem: 'no-signing' };
    // An older case simply has no key; a case that had one and lost it
    // from case.json is never "not signed" (see signingTrace).
    const trace = await signingTrace(dir, caseId, sealLines);
    return trace === undefined ? { state: 'none' } : { state: 'invalid', problem: 'signing-removed', detail: trace };
  }
  if (signing.alg !== SIGNING_ALG || typeof signing.publicKey !== 'string' || unb64(signing.publicKey).length !== 32) return { state: 'invalid', problem: 'bad-key' };
  const fingerprint = fingerprintOf(caseId, signing);
  const matches = expected === undefined ? undefined : normaliseFingerprint(expected) === fingerprint;
  const base = { fingerprint, ...(matches === undefined ? {} : { matches }) };
  if (matches === false) return { ...base, state: 'invalid', problem: 'fingerprint-mismatch' };
  const numbers = (await readdir(join(dir, SIGNATURES)).catch(() => [] as string[]))
    .map((n) => /^(\d+)\.json$/u.exec(n)?.[1])
    .filter((n): n is string => n !== undefined)
    .map(Number)
    .filter((n) => n >= 1 && n <= sealLines.length)
    .sort((a, b) => b - a);
  // The newest signature that verifies and covers the line at its place
  // counts. Others are left over from steps cut short (written before
  // their line) and are skipped; deleting the newest one on purpose does
  // not help an attacker, because every signature belongs to a line only
  // a key holder writes, which then fails the rule for later lines.
  let s: CaseStatement | undefined;
  for (const n of numbers) {
    const record = await readFile(join(dir, SIGNATURES, `${n}.json`), 'utf8').then((t) => JSON.parse(t) as SignedStatement, () => undefined);
    let good = false;
    try {
      good = record !== undefined && typeof record.signed === 'string' && typeof record.signature === 'string' && slh.verify(unb64(record.signature), new TextEncoder().encode(record.signed), unb64(signing.publicKey));
    } catch {
      good = false;
    }
    if (!good || record === undefined) continue;
    const candidate = JSON.parse(record.signed) as CaseStatement;
    if (candidate.schema === 'print-to-pdf/case-statement' && candidate.caseId === caseId && candidate.seq === n && sha(sealLines[n - 1] ?? '') === candidate.sealLineSha256) {
      s = candidate;
      break;
    }
  }
  if (s === undefined) return { ...base, state: 'invalid', problem: numbers.length === 0 ? 'signatures-missing' : 'signature-invalid' };
  if (sha(snapshot.caseJson) !== s.caseJsonSha256) return { ...base, state: 'invalid', problem: 'case-json-changed' };
  if (JSON.stringify(recipientHashes(snapshot)) !== JSON.stringify(s.recipients)) return { ...base, state: 'invalid', problem: 'recipients-changed' };
  const stamps = new Map(snapshot.stamps.map((x) => [x.file, x.sha256]));
  // The stamp over a destruction line is written right after the line; if
  // the run stopped in between, the stamp is missing (never different).
  const destroyedStamp = (lines0: readonly string[]): string | undefined => {
    const covered = JSON.parse(lines0[s.seq - 1] as string) as { action?: string };
    return covered.action === 'destroyed' ? `seal-stamps/seal-${s.seq}.tsr` : undefined;
  };
  const mayMiss = destroyedStamp(sealLines);
  for (const x of s.stamps ?? []) {
    const now = stamps.get(x.file);
    if (now === x.sha256 || (now === undefined && x.file === mayMiss)) continue;
    return { ...base, state: 'invalid', problem: 'stamps-changed', detail: x.file };
  }
  const lines = sealLines.map((l) => JSON.parse(l) as Line);
  const tail = keylessTail(lines[s.seq - 1] as Line, lines.slice(0, s.seq).filter((l) => l.action === 'event').length, lines.slice(s.seq));
  if ('bad' in tail) return { ...base, state: 'invalid', problem: 'unsigned-line', detail: String(tail.bad) };
  // Time-stamps added later may only belong to captures added later.
  const signedStamps = new Set((s.stamps ?? []).map((x) => x.file));
  const eventsBefore = lines.slice(0, s.seq).filter((l) => l.action === 'event').length;
  for (const file of stamps.keys()) {
    if (signedStamps.has(file)) continue;
    const n = /^seal-stamps\/(\d+)(?:\.[2-9]|\.late)?\.tsr$/u.exec(file)?.[1];
    if (n === undefined || Number(n) <= eventsBefore) return { ...base, state: 'invalid', problem: 'stamps-changed', detail: file };
  }
  return { ...base, state: 'valid', seq: s.seq, unsignedCaptures: tail.captures };
}

/** One pinned case on a capture device. */
export interface Pin {
  readonly fingerprint: string;
  /** Last seal line this device has seen, and its hash. */
  readonly seq: number;
  readonly lineSha256: string;
  /** True only if the fingerprint was given by the user (another channel). */
  readonly verified: boolean;
}

/** Everything a device has pinned. */
interface PinStore {
  readonly cases: Record<string, Pin>;
  /** Case folder (as typed and as resolved) to the case identifiers seen there. */
  readonly locations: Record<string, string[]>;
}

/**
 * What: Where this device keeps its pinned cases.
 * Why: A capture device must remember each case's fingerprint, the last
 *   state it saw and which cases it found in which folder.
 * Security/quality: In the user's own configuration folder, never inside
 *   a case. PRINT_TO_PDF_CONFIG_DIR overrides it (tests); it must not
 *   point at the medium that holds the case.
 */
export function pinFile(env: NodeJS.ProcessEnv = process.env): string {
  return join(configDir(env), 'case-pins.json');
}

/**
 * What: The user's own configuration folder of the tool.
 * Why: Pins and the device key live there, apart from any case.
 * Security/quality: PRINT_TO_PDF_CONFIG_DIR overrides it (tests); it must
 *   not point at the medium that holds a case.
 */
export function configDir(env: NodeJS.ProcessEnv = process.env): string {
  const own = env['PRINT_TO_PDF_CONFIG_DIR'];
  if (own !== undefined && own !== '') return own;
  if (process.platform === 'darwin') return join(homedir(), 'Library', 'Application Support', 'print-to-pdf');
  if (process.platform === 'win32') return join(env['APPDATA'] ?? join(homedir(), 'AppData', 'Roaming'), 'print-to-pdf');
  return join(env['XDG_CONFIG_HOME'] ?? join(homedir(), '.config'), 'print-to-pdf');
}

/**
 * What: Reads the pin store.
 * Why: Shared by reading and writing pins.
 * Security/quality: A missing file is an empty store; a damaged one throws
 *   (fail closed), so a broken file never silently means "first contact".
 *   Objects without prototype, so identifiers such as "__proto__" cannot
 *   reach built-in properties.
 */
async function readStore(env: NodeJS.ProcessEnv): Promise<PinStore> {
  const text = await readFile(pinFile(env), 'utf8').catch((error: NodeJS.ErrnoException) => {
    if (error.code === 'ENOENT') return undefined;
    throw error;
  });
  const cases = Object.create(null) as Record<string, Pin>;
  const locations = Object.create(null) as Record<string, string[]>;
  if (text === undefined) return { cases, locations };
  const parsed = JSON.parse(text) as { cases?: Record<string, Pin>; locations?: Record<string, string[] | string> };
  Object.assign(cases, parsed.cases ?? {});
  for (const [k, v] of Object.entries(parsed.locations ?? {})) locations[k] = Array.isArray(v) ? v : [v];
  return { cases, locations };
}

/**
 * What: Reads the pin of one case and which cases were seen before in the
 *   given folder names (as typed and as resolved).
 * Why: Before capturing, checking or signing, the device compares the case
 *   with what it knows: another, unknown case in a known folder means the
 *   folder may have been swapped (also through a link).
 * Security/quality: See readStore (fails closed on a damaged file).
 */
export async function readPin(caseId: string, locations: readonly string[], env: NodeJS.ProcessEnv = process.env): Promise<{ pin?: Pin; folderKnown: boolean; otherCasesThere: boolean }> {
  const store = await readStore(env);
  const pin = store.cases[caseId];
  const seen = locations.flatMap((l) => store.locations[l] ?? []);
  return { ...(pin === undefined ? {} : { pin }), folderKnown: seen.length > 0, otherCasesThere: seen.length > 0 && !seen.includes(caseId) };
}

/**
 * What: Stores the pin of one case and the folders it was found in.
 * Why: After the first contact and after every capture.
 * Security/quality:
 *   - Folder 0700, file 0600; an exclusive lock file around reading and
 *     writing, so two runs never lose each other's pins; new file and
 *     rename. If that fails, the new file is removed again and the old
 *     store stays as it was.
 *   - A lock that cannot be removed does not turn a stored pin into an
 *     error, nor hide an earlier one (see freeLock); another process
 *     removes it once it is 30 seconds old, or reports why it cannot.
 *   - Merged with what is stored: for the same fingerprint the further
 *     state and the "verified" mark are kept, so an older run never moves
 *     a pin back, also when it was asked to replace it. Another
 *     fingerprint replaces the pin only when asked.
 */
export async function writePin(caseId: string, locations: readonly string[], pin: Pin, env: NodeJS.ProcessEnv = process.env, replace = false, fs: LockFs = NODE_LOCK_FS): Promise<void> {
  const file = pinFile(env);
  await mkdir(join(file, '..'), { recursive: true, mode: 0o700 });
  const lock = `${file}.lock`;
  const held = `${process.pid} ${randomUUID()}`;
  // A lock older than 30 seconds is left over from a stopped run.
  await takeLock(fs, lock, held, 0o600, async (tries) => {
    const age = await stat(lock).then((x) => Date.now() - x.mtimeMs, () => 0);
    if (age > 30_000) return true;
    if (tries > 200) throw new Error(`the pin file is locked by another run: ${lock}`);
    return false;
  });
  try {
    const store = await readStore(env);
    const old = store.cases[caseId];
    if (old === undefined || (replace && old.fingerprint !== pin.fingerprint)) store.cases[caseId] = pin;
    else if (old.fingerprint === pin.fingerprint) store.cases[caseId] = { ...(pin.seq >= old.seq ? pin : old), verified: old.verified || pin.verified };
    for (const l of locations) store.locations[l] = [...new Set([...(store.locations[l] ?? []), caseId])];
    const tmp = `${file}.${randomUUID()}.tmp`;
    try {
      await fs.create(tmp, `${JSON.stringify(store, null, 2)}\n`, 0o600);
      await whileBusy(fs, () => fs.rename(tmp, file));
    } catch (error) {
      await whileBusy(fs, () => fs.remove(tmp)).catch(() => undefined);
      throw error;
    }
  } finally {
    await freeLock(fs, lock, held);
  }
}

/**
 * What: The pin that counts for an unencrypted case when the user may ask
 *   to replace it: none if a new fingerprint replaces the stored one, else
 *   the stored pin.
 * Why: --replace-pin takes on a new fingerprint. With the one already
 *   stored it changes nothing, as for encrypted cases.
 * Security/quality: Otherwise an older version of the same case, put back
 *   in place, would be accepted and the remembered state moved back. Pure.
 */
export function countingPin(pin: Pin | undefined, given: string | undefined, replace: boolean | undefined): Pin | undefined {
  return replace === true && given !== undefined && pin?.fingerprint !== given ? undefined : pin;
}

/**
 * What: Tells whether the seal continues the state a device last saw.
 * Why: A case that was rolled back must be refused before anything is
 *   captured into it.
 * Security/quality: Compares the hash of the remembered line at its place.
 */
export function continuesPin(pin: Pin, sealLines: readonly string[]): boolean {
  return pin.seq <= sealLines.length && sha(sealLines[pin.seq - 1] ?? '') === pin.lineSha256;
}

/**
 * What: The pin entry for the current end of a seal.
 * Why: Written after the first contact and after every capture.
 * Security/quality: "verified" is passed through unchanged; only a
 *   fingerprint the user typed may set it.
 */
export function pinAt(fingerprint: string, sealLines: readonly string[], verified: boolean): Pin {
  return { fingerprint, seq: sealLines.length, lineSha256: sha(sealLines[sealLines.length - 1] ?? ''), verified };
}
