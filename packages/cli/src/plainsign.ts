/**
 * Signing key and signed statements of an unencrypted ("plain") case.
 *
 * What: An optional SLH-DSA-SHA2-128s key per plain case. The public half
 *   is in case.json ("signing"), the secret half in "casekey/signing.age",
 *   locked with the signing passphrase (age scrypt). Statements in
 *   "signatures/<seq>.json" confirm the case log up to line <seq> and the
 *   exact case.json.
 * Why: Key-holder lines (the device register) must be told apart from
 *   lines anyone with write access could add, and a case that was rolled
 *   back or changed must show it, also without encryption.
 * Security/quality:
 *   - The same method, fingerprint and pin as encrypted cases, so the two
 *     kinds of case are checked the same way.
 *   - A statement is signed before the line it covers is written; if the
 *     line cannot be written, the statement is removed again.
 *   - Limit (said in the guide): a plain case stays readable and writable
 *     for anyone with write access; signatures make changes to the
 *     register and roll-backs visible, they do not prevent them.
 */

import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdir, readdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { slh_dsa_sha2_128s as slh } from '@noble/post-quantum/slh-dsa.js';
import { lockWithKey, openWithKey } from './casekeys.ts';
import { fingerprintOf, newSigningKey, publicKeyOfSecret, SIGNATURES, SIGNING_ALG, type SigningInfo } from './casesign.ts';

/** File of the locked secret signing key of a plain case. */
export const PLAIN_SIGNING_FILE = 'casekey/signing.age';
/** Shortest signing passphrase accepted. */
export const MIN_SIGNING_PASSPHRASE = 12;

/** What a plain case statement confirms. */
export interface LogStatement {
  readonly schema: 'print-to-pdf/case-log-statement';
  readonly schemaVersion: 1;
  readonly caseId: string;
  /** Number of case log lines covered. */
  readonly seq: number;
  /** SHA-256 of the last covered line as written. */
  readonly lineSha256: string;
  /** SHA-256 of the exact bytes of case.json. */
  readonly caseJsonSha256: string;
  /**
   * "keyholder-line": made for a key-holder line before it was written;
   * "state": confirms the case as it is ("case sign", new key).
   */
  readonly purpose: 'keyholder-line' | 'state';
  readonly at: string;
}

/** A signed statement as stored in signatures/<seq>.json. */
interface SignedLogStatement {
  readonly statement: LogStatement;
  readonly signature: string;
  readonly signed: string;
}

/** The encrypted content of casekey/signing.age in a plain case. */
interface PlainSigningSecret {
  readonly schema: 'print-to-pdf/plain-case-signing-key';
  readonly schemaVersion: 1;
  readonly caseId: string;
  readonly publicKey: string;
  readonly secretKey: string;
}

/** Why a signing step of a plain case failed. */
export type PlainSignReason = 'weak-passphrase' | 'wrong-passphrase' | 'no-key' | 'has-key' | 'damaged' | 'needs-passphrase';

/** A signing step that cannot be done. */
export class PlainSignError extends Error {
  readonly reason: PlainSignReason;
  constructor(reason: PlainSignReason, message: string) {
    super(message);
    this.reason = reason;
    this.name = 'PlainSignError';
  }
}

const sha = (data: string | Uint8Array): string => createHash('sha256').update(data).digest('hex');
const unb64 = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, 'base64'));

/**
 * What: The signing data of a plain case.json, if it has a valid one.
 * Why: Decides which key statements are checked against.
 * Security/quality: Parses untrusted text; a field of the wrong form gives
 *   undefined here, and callers must then use hasSigningField, so a broken
 *   field is never taken for "no key".
 */
export function plainSigningOf(caseJson: Uint8Array): SigningInfo | undefined {
  try {
    const info = JSON.parse(new TextDecoder().decode(caseJson)) as { signing?: { alg?: unknown; publicKey?: unknown } };
    const s = info.signing;
    if (s === undefined) return undefined;
    if (s.alg !== SIGNING_ALG || typeof s.publicKey !== 'string' || !/^[A-Za-z0-9+/]{43}=$/u.test(s.publicKey)) return undefined;
    return { alg: SIGNING_ALG, publicKey: s.publicKey };
  } catch {
    return undefined;
  }
}

/**
 * What: Gives a plain case its signing key and writes the public half into
 *   case.json.
 * Why: "case init --signing-passphrase" and upgrading with "case sign".
 * Security/quality: Never replaces a key. The locked secret is written
 *   first (new file); case.json is replaced through a new file and rename,
 *   keeping every other field exactly.
 */
export async function createPlainSigningKey(dir: string, caseId: string, passphrase: string): Promise<{ signing: SigningInfo; secretKey: string; fingerprint: string }> {
  if ([...passphrase].length < MIN_SIGNING_PASSPHRASE) throw new PlainSignError('weak-passphrase', String(MIN_SIGNING_PASSPHRASE));
  const caseJsonFile = join(dir, 'case.json');
  const before = await readFile(caseJsonFile, 'utf8');
  const info = JSON.parse(before) as Record<string, unknown>;
  if (info.signing !== undefined) throw new PlainSignError('has-key', caseJsonFile);
  const keys = newSigningKey();
  const secret: PlainSigningSecret = { schema: 'print-to-pdf/plain-case-signing-key', schemaVersion: 1, caseId, publicKey: keys.publicKey, secretKey: keys.secretKey };
  await mkdir(join(dir, 'casekey'), { recursive: true, mode: 0o755 });
  await writeFile(join(dir, PLAIN_SIGNING_FILE), await lockWithKey(new TextEncoder().encode(JSON.stringify(secret)), passphrase, false), { flag: 'wx', mode: 0o644 });
  const signing: SigningInfo = { alg: SIGNING_ALG, publicKey: keys.publicKey };
  const tmp = join(dir, `.case.json.${randomUUID()}.tmp`);
  await writeFile(tmp, `${JSON.stringify({ ...info, signing }, null, 2)}\n`, { flag: 'wx', mode: 0o644 });
  await rename(tmp, caseJsonFile);
  return { signing, secretKey: keys.secretKey, fingerprint: fingerprintOf(caseId, signing) };
}

/**
 * What: Opens the secret signing key of a plain case.
 * Why: Before a key-holder line or a statement is signed.
 * Security/quality: The opened key must belong to this case and derive
 *   back to the public key in case.json, so a swapped key file is refused.
 */
export async function openPlainSigningKey(dir: string, caseId: string, caseJson: Uint8Array, passphrase: string): Promise<string> {
  const signing = plainSigningOf(caseJson);
  if (signing === undefined) throw new PlainSignError('no-key', join(dir, 'case.json'));
  const cipher = await readFile(join(dir, PLAIN_SIGNING_FILE)).catch(() => undefined);
  if (cipher === undefined) throw new PlainSignError('damaged', join(dir, PLAIN_SIGNING_FILE));
  let plain: Uint8Array;
  try {
    plain = await openWithKey(new Uint8Array(cipher), passphrase);
  } catch {
    throw new PlainSignError('wrong-passphrase', join(dir, PLAIN_SIGNING_FILE));
  }
  let secret: PlainSigningSecret;
  try {
    secret = JSON.parse(new TextDecoder().decode(plain)) as PlainSigningSecret;
  } catch {
    throw new PlainSignError('damaged', join(dir, PLAIN_SIGNING_FILE));
  }
  if (secret.schema !== 'print-to-pdf/plain-case-signing-key' || secret.caseId !== caseId || secret.publicKey !== signing.publicKey || publicKeyOfSecret(secret.secretKey) !== signing.publicKey) {
    throw new PlainSignError('damaged', join(dir, PLAIN_SIGNING_FILE));
  }
  return secret.secretKey;
}

/**
 * What: Signs a statement over the case log up to its last line and
 *   case.json, and writes it as signatures/<seq>.json.
 * Why: Called before a key-holder line is appended (with that line as the
 *   last one, purpose "keyholder-line") and by "case sign" (purpose
 *   "state").
 * Security/quality: A file already there under that name is a leftover
 *   (the check ignores it); it is moved aside to a name the check never
 *   reads, never overwritten in place, so a stopped run cannot block the
 *   case. Returns the path, so the caller can remove it if the line it
 *   covers cannot be written.
 */
export async function signLogState(dir: string, caseId: string, lines: readonly string[], caseJson: Uint8Array, secretKey: string, at: string, purpose: LogStatement['purpose']): Promise<string> {
  const bytes = statementBytes(caseId, lines, caseJson, secretKey, at, purpose);
  await mkdir(join(dir, SIGNATURES), { recursive: true, mode: 0o755 });
  const file = join(dir, SIGNATURES, `${lines.length}.json`);
  await moveAside(file);
  await writeFile(file, bytes, { flag: 'wx', mode: 0o644 });
  return file;
}

/**
 * What: The bytes of a signed statement over the case log up to its last
 *   line and case.json, as stored in "signatures/<seq>.json".
 * Why: Cases stored in OCFL put the statement into the same version as
 *   the line it covers; the folder layout writes it as a file.
 * Security/quality: About 2.5 seconds (SLH-DSA-128s); the readable copy
 *   is exactly the signed text.
 */
export function statementBytes(caseId: string, lines: readonly string[], caseJson: Uint8Array, secretKey: string, at: string, purpose: LogStatement['purpose']): Uint8Array {
  const last = lines[lines.length - 1];
  if (last === undefined) throw new RangeError('Nothing to sign');
  const statement: LogStatement = { schema: 'print-to-pdf/case-log-statement', schemaVersion: 1, caseId, seq: lines.length, lineSha256: sha(last), caseJsonSha256: sha(caseJson), purpose, at };
  const signed = JSON.stringify(statement);
  const record: SignedLogStatement = { statement, signature: Buffer.from(slh.sign(new TextEncoder().encode(signed), unb64(secretKey))).toString('base64'), signed };
  return new TextEncoder().encode(`${JSON.stringify(record)}\n`);
}

/** Where statements are read from: a case folder, or a list and a reader. */
export type StatementSource = string | { readonly names: () => Promise<string[]>; readonly read: (name: string) => Promise<Uint8Array | undefined> };

/** Lists and reads statement files from either kind of source. */
function statementAccess(source: StatementSource): { names: () => Promise<string[]>; read: (name: string) => Promise<Uint8Array | undefined> } {
  if (typeof source !== 'string') return source;
  return {
    names: () => readdir(join(source, SIGNATURES)).catch(() => [] as string[]),
    read: (name) => readFile(join(source, SIGNATURES, name)).then((b) => new Uint8Array(b), () => undefined),
  };
}

/**
 * What: Moves a file that is in the way to "<name>.leftover-<random>".
 * Why: Signatures and statements are written before their line; a run
 *   that stopped in between leaves one behind under the name the next
 *   write needs.
 * Security/quality: Rename only (nothing is deleted, so it can still be
 *   looked at); a missing file is fine; no link is followed by rename.
 */
export async function moveAside(file: string): Promise<void> {
  await rename(file, `${file}.leftover-${randomUUID()}`).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== 'ENOENT') throw error;
  });
}

/**
 * What: Removes a statement whose line could not be written.
 * Why: Keeps the folder tidy after a caught error; a stopped run is
 *   handled by moveAside instead.
 * Security/quality: Removes only the given file.
 */
export async function dropStatement(file: string): Promise<void> {
  await rm(file, { force: true });
}

/**
 * What: A random value for a key-holder line (16 bytes as hex).
 * Why: So a statement signed before its line never fits a line someone
 *   rebuilds from public data.
 * Security/quality: System randomness.
 */
export function lineNonce(): string {
  return randomBytes(16).toString('hex');
}

/** What the signature check of a plain case found. */
export interface PlainSignatureCheck {
  /** Set when case.json names a signing key. */
  readonly fingerprint?: string;
  /** Number of lines the newest valid statement covers (0: none). */
  readonly signedUpTo: number;
  /** Lines after the newest valid statement. */
  readonly unsignedAfter: number;
  readonly problems: readonly string[];
  /**
   * Statement files that do not verify or fit no line: left over from a
   * run that stopped between signing and writing, or put there by someone
   * else. They are ignored and only counted.
   */
  readonly leftovers?: number;
  /**
   * Register lines in a case without a signing key (an opened working copy
   * of an encrypted case, or a case never signed): shown as statements
   * only, since nothing here can confirm them.
   */
  readonly unconfirmedRegister?: readonly number[];
}

/**
 * What: Tells whether case.json carries a "signing" field at all, valid or
 *   not.
 * Why: A field of the wrong form must count as a broken key, never as "no
 *   key", or changing it would switch every check off.
 * Security/quality: Parses untrusted text; any parse error counts as
 *   "present", so a damaged case.json is never read as unsigned.
 */
export function hasSigningField(caseJson: Uint8Array): boolean {
  try {
    return (JSON.parse(new TextDecoder().decode(caseJson)) as { signing?: unknown }).signing !== undefined;
  } catch {
    return true;
  }
}

/**
 * What: Checks the statements of a plain case against its log and
 *   case.json.
 * Why: "case check", every write into a signed plain case, and before a
 *   key holder signs anything.
 * Security/quality:
 *   - A statement counts only if it verifies, belongs to the case, carries
 *     its own number, says exactly what was signed and names the hash of
 *     that very line. Files that do not are leftovers: ignored and counted,
 *     so a stray file can neither block the case nor confirm anything.
 *   - Every key-holder line (device register) needs a statement made for
 *     exactly that line with the purpose "keyholder-line"; a statement that
 *     only confirms the state ("state") never stands in for it, so "case
 *     sign" cannot bless a register line someone else wrote.
 *   - The newest statement must name the current case.json; a "signing"
 *     field of the wrong form is a problem, not "no key".
 *   - In a case without a signing key (for example the opened working copy
 *     of an encrypted case, whose own signature was checked when it was
 *     opened) register lines cannot be confirmed here; they are listed as
 *     unconfirmed.
 *   - In a case stored in OCFL ("stored"), a statement for an existing
 *     line that does not fit it is not a leftover: there no stopped run
 *     can leave one (the leftover tolerance is for the folder layout only,
 *     where a statement is written before its line). The storage check
 *     reports it (storageOddities).
 *   - Statements without a signing key in case.json mean the key was taken
 *     out (a case without a key never gets statements): that is a problem,
 *     never a mere hint, so removing the key cannot turn a forged
 *     key-holder line into an "unconfirmed" one.
 */
export async function checkPlainSignatures(dir: StatementSource, caseId: string, lines: readonly string[], caseJson: Uint8Array, keyholderSeqs: readonly number[], options: { readonly stored?: boolean } = {}): Promise<PlainSignatureCheck> {
  const signing = plainSigningOf(caseJson);
  const problems: string[] = [];
  if (signing === undefined) {
    if (hasSigningField(caseJson)) problems.push('case.json names a signing key of the wrong form');
    const statements = (await statementAccess(dir).names()).filter((n) => /^[1-9][0-9]{0,8}\.json$/u.test(n));
    if (statements.length > 0) problems.push(`case.json names no signing key, but ${statements.length} signature statement(s) exist (was the key removed?)`);
    return { signedUpTo: 0, unsignedAfter: lines.length, problems, ...(keyholderSeqs.length === 0 ? {} : { unconfirmedRegister: keyholderSeqs }) };
  }
  const valid = new Map<number, LogStatement>();
  let leftovers = 0;
  const access = statementAccess(dir);
  for (const name of await access.names()) {
    const match = /^([1-9][0-9]{0,8})\.json$/u.exec(name);
    if (match === null) continue;
    const n = Number(match[1]);
    const statement = await readStatement(await access.read(name), signing.publicKey);
    const fits = statement !== undefined && statement.caseId === caseId && statement.seq === n && n <= lines.length && sha(lines[n - 1] as string) === statement.lineSha256;
    if (fits) valid.set(n, statement);
    // In OCFL storage a statement is written in the same version as its
    // line (or by the sign step), never before it: one for an existing
    // line that does not fit was put there, not left by a stopped run. The
    // storage check reports it as a file that belongs to no line (which
    // also stops every write); it is not counted as a leftover here.
    else if (!(options.stored === true && n <= lines.length)) leftovers += 1;
  }
  const newest = Math.max(0, ...valid.keys());
  if (newest > 0 && valid.get(newest)?.caseJsonSha256 !== sha(caseJson)) problems.push('case.json changed after the last signature');
  for (const seq of keyholderSeqs) if (valid.get(seq)?.purpose !== 'keyholder-line') problems.push(`line ${seq}: a key-holder line without its signature`);
  return { fingerprint: fingerprintOf(caseId, signing), signedUpTo: newest, unsignedAfter: lines.length - newest, problems, ...(leftovers === 0 ? {} : { leftovers }) };
}

/**
 * What: Reads one statement file and returns the statement if its
 *   signature holds.
 * Why: Shared by the check and by signing (to see whether a file already
 *   there is a real statement for the current line).
 * Security/quality: The readable copy must equal the signed text; the
 *   form is checked; any error gives undefined.
 */
async function readStatement(bytes: Uint8Array | undefined, publicKey: string): Promise<LogStatement | undefined> {
  try {
    if (bytes === undefined) return undefined;
    const record = JSON.parse(new TextDecoder().decode(bytes)) as SignedLogStatement;
    if (typeof record.signed !== 'string' || typeof record.signature !== 'string') return undefined;
    if (!slh.verify(unb64(record.signature), new TextEncoder().encode(record.signed), unb64(publicKey))) return undefined;
    if (JSON.stringify(record.statement) !== record.signed) return undefined;
    const statement = JSON.parse(record.signed) as LogStatement;
    if (statement.schema !== 'print-to-pdf/case-log-statement' || (statement.purpose !== 'state' && statement.purpose !== 'keyholder-line')) return undefined;
    return statement;
  } catch {
    return undefined;
  }
}

/**
 * What: Tells whether a statement file is a valid statement for line seq
 *   of this case.
 * Why: Moving a case from the folder layout into OCFL storage takes only
 *   statements that fit their line; leftovers stay behind, because in
 *   OCFL storage a statement that does not fit counts as a problem.
 * Security/quality: Uses the same reading as the check.
 */
export async function statementFits(bytes: Uint8Array | undefined, caseId: string, seq: number, line: string, publicKey: string): Promise<boolean> {
  const statement = await readStatement(bytes, publicKey);
  return statement !== undefined && statement.caseId === caseId && statement.seq === seq && statement.lineSha256 === sha(line);
}

/**
 * What: Tells whether a valid statement for exactly the current last line
 *   already exists.
 * Why: "case sign" signs nothing twice, but must not mistake a leftover
 *   for a statement.
 * Security/quality: Uses the same reading as the check.
 */
export async function hasStatementFor(dir: StatementSource, caseId: string, lines: readonly string[], publicKey: string): Promise<boolean> {
  const n = lines.length;
  const statement = await readStatement(await statementAccess(dir).read(`${n}.json`), publicKey);
  return statement !== undefined && statement.caseId === caseId && statement.seq === n && statement.lineSha256 === sha(lines[n - 1] as string);
}
