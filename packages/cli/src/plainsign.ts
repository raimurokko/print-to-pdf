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
 *   - A new key is named in case.json only after a statement made with it is
 *     stored (giveSigningKey), so a key without a statement is an error.
 *   - Limit (said in the guide): a plain case stays readable and writable
 *     for anyone with write access; signatures make changes to the
 *     register and roll-backs visible, they do not prevent them.
 */

import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, rmdirSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { lstat, readdir, rename, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { slh_dsa_sha2_128s as slh } from '@noble/post-quantum/slh-dsa.js';
import { lockWithKey, openWithKey } from './casekeys.ts';
import { fingerprintOf, newSigningKey, publicKeyOfSecret, SIGNATURES, SIGNING_ALG, type SigningInfo } from './casesign.ts';
import { onSignal } from './cleanup.ts';
import { isReadFault, NotPlainStoredError, UnreadableError } from './ocfl.ts';
import { NotPlainFileError, readPlainFile } from './plainfile.ts';

/** File of the locked secret signing key of a plain case. */
export const PLAIN_SIGNING_FILE = 'casekey/signing.age';
/** Its folder. */
const KEY_FOLDER = 'casekey';
/** Sizes of the two halves of a signing key (FIPS 205, SLH-DSA-SHA2-128s). */
const PUBLIC_KEY_BYTES = 32;
const SECRET_KEY_BYTES = 64;
/**
 * The finding for a key file in a case without any event. Making such a case
 * may have been cut short, but deleted files leave the same picture, so it
 * names both causes.
 */
export const KEY_WITHOUT_EVENT = 'there is a signing key file but no event: files of the case are missing, or making the case was cut short';

/** File name of a statement: the number of the line it covers. */
const STATEMENT_NAME = /^([1-9][0-9]{0,8})\.json$/u;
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

/**
 * Why a signing step of a plain case failed. "cut-short": a key file and no
 * statement (a stopped run, or signatures that were removed).
 * "key-field-removed": statements, but case.json names no key, and this is
 * not what a stopped run leaves. "finish-later": failed after the statement
 * may be stored; "case sign" finishes. "init-cut-short": a new case has no
 * event and must be made anew. "init-key-left": the same, and its key file
 * could not be removed.
 */
export type PlainSignReason = 'weak-passphrase' | 'wrong-passphrase' | 'no-key' | 'has-key' | 'damaged' | 'needs-passphrase' | 'cut-short' | 'key-field-removed' | 'finish-later' | 'init-cut-short' | 'init-key-left';

/** A signing step that cannot be done. */
export class PlainSignError extends Error {
  readonly reason: PlainSignReason;
  constructor(reason: PlainSignReason, message: string, cause?: unknown) {
    super(message, cause === undefined ? undefined : { cause });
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

/** How the detail of a refusal begins if the reason is the case's signature; the findings follow, joined by "; ". */
export const SIGNATURE_WRONG = 'case signature: ';

/** Points at which a test can hold a run that gives a case its signing key. */
export type SignPoint =
  | 'sign-checked'
  | 'sign-key-written'
  | 'sign-statement-made'
  | 'sign-version-moved'
  | 'sign-inventory-placed'
  | 'sign-statement-stored'
  | 'sign-case-json-written'
  | 'sign-case-json-placed'
  | 'sign-remembered';

/** The file steps of giving a case its signing key; tests can replace them. */
export interface SignFs {
  mkdirSync(path: string, options: { mode: number }): void;
  writeFileSync(path: string, data: Uint8Array, options: { flag: 'wx'; mode: number }): void;
  renameSync(from: string, to: string): void;
  rmSync(path: string): void;
  rmdirSync(path: string): void;
}

/**
 * What: The real file steps (see SignFs).
 * Why: Synchronous, so a stop signal is handled before or after a step and
 *   never in the middle of one.
 * Security/quality: A new file is flushed to the disk before the next step
 *   relies on it. "rmSync" removes one file only, never a folder.
 */
export const NODE_SIGN_FS: SignFs = {
  mkdirSync: (path, options) => mkdirSync(path, options),
  writeFileSync: (path, data, options) => {
    const fd = openSync(path, options.flag, options.mode);
    try {
      writeFileSync(fd, data);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  },
  renameSync,
  rmSync: (path) => unlinkSync(path),
  rmdirSync,
};

/** What a caller or a test can add to a run that gives a case its signing key. */
export interface SignHooks {
  /** For tests: holds the run at a point; an error thrown here counts as a failure of the step. */
  readonly pause?: (point: SignPoint) => Promise<void>;
  /** For tests: replaces the file steps. */
  readonly fs?: SignFs;
  /**
   * Told on a stop signal, synchronously, what became of the new key: taken
   * back, stored so far that "case sign" can finish, or left although it
   * should have been taken back.
   */
  readonly onStop?: (what: 'taken-back' | 'finish-later' | 'left') => void;
}

/** A signing key that is being given to a case. */
export interface NewSigningKey {
  readonly signing: SigningInfo;
  readonly secretKey: string;
  readonly fingerprint: string;
  /** case.json as it will be once it names the key; statements are made over this. */
  readonly caseJson: Uint8Array;
}

/**
 * What: case.json with the public signing key added.
 * Why: The statement is made over these bytes before they are written, and a
 *   later run must arrive at exactly the same ones to finish.
 * Security/quality: Keeps every other field; depends on nothing but the two
 *   inputs.
 */
export function caseJsonWithKey(caseJson: Uint8Array, signing: SigningInfo): Uint8Array {
  const info = JSON.parse(new TextDecoder().decode(caseJson)) as Record<string, unknown>;
  return new TextEncoder().encode(`${JSON.stringify({ ...info, signing }, null, 2)}\n`);
}

/**
 * What: Makes a signing key for a case and locks its secret half with the
 *   passphrase; writes nothing.
 * Why: Everything that can be refused is refused before the first file.
 * Security/quality: Never for a case that has a key; the passphrase must
 *   have the minimum length.
 */
export async function newPlainSigningKey(caseId: string, caseJson: Uint8Array, passphrase: string): Promise<NewSigningKey & { readonly locked: Uint8Array }> {
  if ([...passphrase].length < MIN_SIGNING_PASSPHRASE) throw new PlainSignError('weak-passphrase', String(MIN_SIGNING_PASSPHRASE));
  if (hasSigningField(caseJson)) throw new PlainSignError('has-key', 'case.json');
  const keys = newSigningKey();
  const signing: SigningInfo = { alg: SIGNING_ALG, publicKey: keys.publicKey };
  const locked = await lockWithKey(secretText(caseId, keys.publicKey, keys.secretKey), passphrase, false);
  return { signing, secretKey: keys.secretKey, fingerprint: fingerprintOf(caseId, signing), caseJson: caseJsonWithKey(caseJson, signing), locked };
}

/**
 * What: The text that is locked in "casekey/signing.age".
 * Why: One place fixes its form, so its length is known without opening it
 *   (see signingKeyFileState).
 * Security/quality: Fields of fixed length only.
 */
function secretText(caseId: string, publicKey: string, secretKey: string): Uint8Array {
  const secret: PlainSigningSecret = { schema: 'print-to-pdf/plain-case-signing-key', schemaVersion: 1, caseId, publicKey, secretKey };
  return new TextEncoder().encode(JSON.stringify(secret));
}

/**
 * What: Tells whether nothing at all has this name.
 * Why: The key file and its folder are only made, and only taken back, where
 *   nothing of someone else lies.
 * Security/quality: Asked with lstat, so a broken link counts as something.
 *   Only the system's clear "no" counts; any other error is "there may be".
 */
function isAbsent(path: string): boolean {
  try {
    lstatSync(path);
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ENOENT';
  }
}

/**
 * What: Puts the key file of a new signing key in place and can take it back.
 * Why: A key file without a statement stops every signed step of the case,
 *   so a run that fails before the statement must not leave it.
 * Security/quality: Only the run's own things are removed: the file only if
 *   it is a plain file with exactly the bytes this run locked (they are
 *   random, so nobody else has them) or, after a write that failed, their
 *   beginning; the folder only if it was not there before, is a real folder
 *   and is empty. Looked at right before each removal, because on Windows
 *   removing a "folder" also removes a link to one.
 */
function keyFilePlacer(dir: string, locked: Uint8Array, fs: SignFs): { place: () => void; takeBack: () => boolean } {
  const folder = join(dir, KEY_FOLDER);
  const file = join(dir, PLAIN_SIGNING_FILE);
  let folderMine = false;
  let written: 'no' | 'maybe' | 'yes' = 'no';
  const place = (): void => {
    folderMine = isAbsent(folder);
    if (folderMine) {
      try {
        fs.mkdirSync(folder, { mode: 0o755 });
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'EEXIST') folderMine = false;
        throw error;
      }
    } else if (!lstatSync(folder).isDirectory()) throw new PlainSignError('damaged', folder);
    written = 'maybe';
    try {
      fs.writeFileSync(file, locked, { flag: 'wx', mode: 0o644 });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'EEXIST') written = 'no';
      throw error;
    }
    written = 'yes';
  };
  const takeBack = (): boolean => {
    try {
      if (written !== 'no' && !isAbsent(file)) {
        if (!lstatSync(file).isFile()) return false;
        const there = readFileSync(file);
        const mine = Buffer.from(written === 'yes' ? locked : locked.subarray(0, there.length));
        if (!there.equals(mine)) return false;
        fs.rmSync(file);
      }
      if (folderMine && !isAbsent(folder) && lstatSync(folder).isDirectory() && readdirSync(folder).length === 0) fs.rmdirSync(folder);
      return true;
    } catch {
      return isAbsent(file);
    }
  };
  return { place, takeBack };
}

/**
 * What: Gives a case its signing key: the locked secret first, then the
 *   signed statement (stored by "store"), then case.json with the public
 *   half, then "remember".
 * Why: case.json names the key only once a statement confirms it. So a case
 *   with a key and no statement is never the work of a stopped run, and the
 *   check can call it an error.
 * Security/quality:
 *   - Until a statement may be stored ("stored" is called), a failure or a
 *     stop signal takes back exactly what this run made. From then on
 *     nothing is removed: storage never forgets a statement, and without its
 *     key file it could never be used or explained again.
 *   - "making" says what the case is told when it was taken back: a new case
 *     without any event has to be made anew, a case that was there before is
 *     as it was and gets the real reason.
 */
export async function giveSigningKey<T>(
  dir: string,
  before: Uint8Array,
  key: NewSigningKey & { readonly locked: Uint8Array },
  making: 'case' | 'key',
  hooks: SignHooks,
  store: (key: NewSigningKey, stored: () => void) => Promise<T>,
  remember: (result: T) => Promise<void>,
): Promise<T> {
  const fs = hooks.fs ?? NODE_SIGN_FS;
  const file = join(dir, PLAIN_SIGNING_FILE);
  const placer = keyFilePlacer(dir, key.locked, fs);
  let at: 'nothing' | 'key' | 'stored' | 'done' = 'nothing';
  const forget = onSignal(() => {
    if (at === 'stored') hooks.onStop?.('finish-later');
    else if (at === 'key') {
      // Taken back in any case: written inside the call below, it would not
      // happen without a listener.
      const takenBack = placer.takeBack();
      hooks.onStop?.(takenBack ? 'taken-back' : 'left');
    }
  });
  try {
    await hooks.pause?.('sign-checked');
    at = 'key';
    placer.place();
    await hooks.pause?.('sign-key-written');
    const result = await store(key, () => {
      at = 'stored';
    });
    await hooks.pause?.('sign-statement-stored');
    await replaceCaseJson(dir, before, key.caseJson, hooks);
    await remember(result);
    at = 'done';
    await hooks.pause?.('sign-remembered');
    return result;
  } catch (error) {
    // A new case already has its files, so the user must start anew with it.
    if (at === 'nothing') throw making === 'case' ? new PlainSignError('init-cut-short', `${dir}: ${(error as Error).message}`, error) : error;
    if (at !== 'key') throw new PlainSignError('finish-later', `${dir}: ${(error as Error).message}`, error);
    // In a new case nobody can have removed signatures.
    if (!placer.takeBack()) throw making === 'case' ? new PlainSignError('init-key-left', `${dir}: ${(error as Error).message}`, error) : new PlainSignError('cut-short', `${file}: ${(error as Error).message}`, error);
    if (making === 'case') throw new PlainSignError('init-cut-short', `${dir}: ${(error as Error).message}`, error);
    throw error;
  } finally {
    forget();
  }
}

/**
 * What: Replaces case.json by a version that names the signing key.
 * Why: The last file step of giving a case its key, and the only one of
 *   finishing it after a stopped run.
 * Security/quality: Only if case.json is still what the statement was made
 *   from, so a change of someone else is not lost unseen. Written as a new
 *   file, flushed and renamed; the new file is removed if that fails or the
 *   run is stopped.
 */
export async function replaceCaseJson(dir: string, before: Uint8Array, after: Uint8Array, hooks: SignHooks): Promise<void> {
  const fs = hooks.fs ?? NODE_SIGN_FS;
  const file = join(dir, 'case.json');
  const tmp = join(dir, `.case.json.${randomUUID()}.tmp`);
  const drop = (): void => {
    if (!isAbsent(tmp)) fs.rmSync(tmp);
  };
  const forget = onSignal(drop);
  try {
    fs.writeFileSync(tmp, after, { flag: 'wx', mode: 0o644 });
    await hooks.pause?.('sign-case-json-written');
    if (!readFileSync(file).equals(Buffer.from(before))) throw new Error('case.json was changed meanwhile');
    fs.renameSync(tmp, file);
  } catch (error) {
    try {
      drop();
    } catch {
      // the reason of the failure matters more than the file left beside
    }
    throw error;
  } finally {
    forget();
  }
  await hooks.pause?.('sign-case-json-placed');
}

/**
 * What: Tells whether anything lies under the name of the signing key file.
 * Why: It is the trace of a signing key when case.json names none.
 * Security/quality: Anything but a clear "not there" counts as a trace (a
 *   link or a folder, too), so it cannot be hidden by making it unreadable.
 */
export function hasKeyFile(dir: string): boolean {
  try {
    lstatSync(join(dir, PLAIN_SIGNING_FILE));
    return true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    return code !== 'ENOENT' && code !== 'ENOTDIR';
  }
}

/** Largest key file that is looked at; a real one has less than one KiB. */
const MAX_KEY_FILE = 64 * 1024;

/** What can be wrong with the signing key file; "no-folder": something else than a folder lies in the place of its folder. */
export type SigningKeyFileState = 'missing' | 'damaged' | 'unreadable' | 'no-folder';

/**
 * What: Tells whether something that is not a folder lies in the place of the
 *   key folder (a file, or a link).
 * Why: The case then does not hold its key itself; a copy of the case would
 *   lack it.
 * Security/quality: Reads only. If it cannot be told, the answer is no; the
 *   look at the key file then gives the reason.
 */
export async function keyFolderBlocked(dir: string): Promise<boolean> {
  const folder = join(dir, KEY_FOLDER);
  return lstat(folder).then((s) => !s.isDirectory(), () => false);
}

/**
 * What: Tells whether the key folder is a link that leads to a real folder.
 * Why: Signing works then, but the key is not in the case.
 * Security/quality: Reads only; if it cannot be told, the answer is no.
 */
export async function keyFolderLinked(dir: string): Promise<boolean> {
  const folder = join(dir, KEY_FOLDER);
  return (await lstat(folder).then((s) => s.isSymbolicLink(), () => false)) && stat(folder).then((s) => s.isDirectory(), () => false);
}

/**
 * What: Tells what is wrong with the signing key file as far as that shows
 *   without its passphrase; nothing if it looks right.
 * Why: Without this file nobody can sign the case any more, and people
 *   should learn that while a backup still exists.
 * Security/quality: A plain file with the header of a passphrase-locked age
 *   file and exactly the length its fixed content gives. A changed byte in
 *   the locked data does not show here; only opening it can tell. Nothing is
 *   decrypted, no link is followed.
 */
export async function signingKeyFileState(dir: string, caseId: string): Promise<SigningKeyFileState | undefined> {
  return (await keyFolderBlocked(dir)) ? 'no-folder' : keyFileShape(dir, caseId);
}

/**
 * What: The same for the file alone, also in a folder behind a link.
 * Why: Whoever keeps the key folder on a stick can still sign.
 * Security/quality: See signingKeyFileState. Something else than a folder in
 *   its place counts as a missing file.
 */
export async function keyFileShape(dir: string, caseId: string): Promise<SigningKeyFileState | undefined> {
  const file = join(dir, PLAIN_SIGNING_FILE);
  let data: Uint8Array;
  try {
    const info = await lstat(file);
    if (!info.isFile() || info.size > MAX_KEY_FILE) return 'damaged';
    data = await readPlainFile(file);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    return code === 'ENOENT' || code === 'ENOTDIR' ? 'missing' : 'unreadable';
  }
  const header = /^age-encryption\.org\/v1\n-> scrypt [A-Za-z0-9+/]{22} [1-9][0-9]?\n[A-Za-z0-9+/]{43}\n--- [A-Za-z0-9+/]{43}\n/u.exec(Buffer.from(data).toString('latin1'))?.[0];
  if (header === undefined) return 'damaged';
  // After the header: a 16-byte nonce, the text and its 16-byte tag.
  const text = secretText(caseId, Buffer.alloc(PUBLIC_KEY_BYTES).toString('base64'), Buffer.alloc(SECRET_KEY_BYTES).toString('base64'));
  return data.length === header.length + 16 + text.length + 16 ? undefined : 'damaged';
}

/**
 * What: Finishes giving a case its signing key after a run that was stopped
 *   once its statement was stored: checks everything, writes case.json and
 *   calls "remember".
 * Why: Such a case is whole except for the public key in case.json.
 * Security/quality: The same trace could be left by someone who took the key
 *   out of case.json. So nothing is signed, and case.json is completed only
 *   if there is exactly one statement, for the last line and of the case's
 *   state, no device was registered, the key file opens, belongs to the case
 *   and made that statement, and the statement names exactly the completed
 *   case.json. "check" can refuse (the state this device remembers, foreign
 *   files) before anything is written.
 */
export async function finishSigningKey(
  dir: string,
  at: { readonly source: StatementSource; readonly caseId: string; readonly lines: readonly string[]; readonly caseJson: Uint8Array; readonly keyholderSeqs: readonly number[] },
  passphrase: string,
  hooks: SignHooks,
  check: (key: { readonly fingerprint: string; readonly caseJson: Uint8Array }) => Promise<void>,
  remember: (fingerprint: string) => Promise<void>,
): Promise<string> {
  const access = statementAccess(at.source);
  const names = (await access.names()).filter((n) => STATEMENT_NAME.test(n));
  const file = join(dir, PLAIN_SIGNING_FILE);
  if (names.length === 0) throw new PlainSignError('cut-short', file);
  const removed = (why: string): PlainSignError => new PlainSignError('key-field-removed', `${dir}: ${why}`);
  if (!hasKeyFile(dir)) throw removed('the key file is gone, too');
  if (names.length !== 1 || names[0] !== `${at.lines.length}.json`) throw removed('the statements are not those of a key just made');
  if (at.keyholderSeqs.length > 0) throw removed('the case has device register lines');
  const secret = await openSecret(dir, at.caseId, passphrase);
  const signing: SigningInfo = { alg: SIGNING_ALG, publicKey: secret.publicKey };
  const caseJson = caseJsonWithKey(at.caseJson, signing);
  const statement = await readStatement(await access.read(names[0]), signing.publicKey);
  if (statement === undefined) throw removed('the statement was not made with this key');
  if (statement.caseId !== at.caseId || statement.seq !== at.lines.length || statement.lineSha256 !== sha(at.lines[at.lines.length - 1] as string) || statement.purpose !== 'state') throw removed('the statement is not about the last line');
  if (statement.caseJsonSha256 !== sha(caseJson)) throw removed('case.json is not the one that was signed');
  const fingerprint = fingerprintOf(at.caseId, signing);
  await check({ fingerprint, caseJson });
  try {
    await replaceCaseJson(dir, at.caseJson, caseJson, hooks);
    await remember(fingerprint);
    await hooks.pause?.('sign-remembered');
  } catch (error) {
    throw new PlainSignError('finish-later', `${dir}: ${(error as Error).message}`, error);
  }
  return fingerprint;
}

/**
 * What: Opens the locked signing key file of a plain case.
 * Why: Signing needs it, and so does finishing a key a stopped run left.
 * Security/quality: A file that is visibly broken is called damaged, so
 *   nobody looks for a mistyped passphrase. The key must belong to this case
 *   and its two halves to each other.
 */
async function openSecret(dir: string, caseId: string, passphrase: string): Promise<PlainSigningSecret> {
  const file = join(dir, PLAIN_SIGNING_FILE);
  if ((await keyFileShape(dir, caseId)) !== undefined) throw new PlainSignError('damaged', file);
  const cipher = await readPlainFile(file);
  let plain: Uint8Array;
  try {
    plain = await openWithKey(cipher, passphrase);
  } catch {
    throw new PlainSignError('wrong-passphrase', file);
  }
  let secret: PlainSigningSecret;
  try {
    secret = JSON.parse(new TextDecoder().decode(plain)) as PlainSigningSecret;
    if (secret.schema !== 'print-to-pdf/plain-case-signing-key' || secret.caseId !== caseId || publicKeyOfSecret(secret.secretKey) !== secret.publicKey) throw new Error('other key');
  } catch {
    throw new PlainSignError('damaged', file);
  }
  return secret;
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
  const secret = await openSecret(dir, caseId, passphrase);
  if (secret.publicKey !== signing.publicKey) throw new PlainSignError('damaged', join(dir, PLAIN_SIGNING_FILE));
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
 *   case. Folder and statement are written in one go and "stored" is called
 *   at once, so a stop signal never finds a statement nobody knows of: the
 *   key that made it would be taken back. A failed write leaves neither.
 *   Returns the path, so the caller can remove it if the line it covers
 *   cannot be written.
 */
export async function signLogState(dir: string, caseId: string, lines: readonly string[], caseJson: Uint8Array, secretKey: string, at: string, purpose: LogStatement['purpose'], stored?: () => void): Promise<string> {
  const bytes = statementBytes(caseId, lines, caseJson, secretKey, at, purpose);
  const folder = join(dir, SIGNATURES);
  const file = join(folder, `${lines.length}.json`);
  await moveAside(file);
  const made = mkdirSync(folder, { recursive: true, mode: 0o755 }) !== undefined;
  try {
    writeFileSync(file, bytes, { flag: 'wx', mode: 0o644 });
  } catch (error) {
    // Half a statement would look like the trace of a signed case.
    // Removed in the same go, or a stop signal could leave the rest behind.
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') rmSync(file, { force: true });
    if (made) {
      try {
        rmdirSync(folder);
      } catch {
        // Something else lies in it by now, so it stays.
      }
    }
    throw error;
  }
  stored?.();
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

/** Lists and reads the statements of a case. */
export interface StatementAccess {
  readonly names: () => Promise<string[]>;
  readonly read: (name: string) => Promise<Uint8Array | undefined>;
  /** Whether anything lies where the case keeps its signing key file. */
  readonly keyFile: () => boolean;
  /** What is wrong with that file (see signingKeyFileState). */
  readonly keyFileState: (caseId: string) => Promise<SigningKeyFileState | undefined>;
}

/** Where statements are read from: a case folder, or a list and a reader. */
export type StatementSource = string | StatementAccess;

/**
 * What: Lists and reads statement files from either kind of source.
 * Why: Both layouts are checked by the same rules.
 * Security/quality: A file that cannot be read counts as absent, which stops
 *   every write. Only with "naming" (the check) it is an error, so it can be
 *   named as what it is.
 */
function statementAccess(source: StatementSource, naming = false): StatementAccess {
  if (typeof source !== 'string') return source;
  return {
    names: async () => {
      const folder = join(source, SIGNATURES);
      // Behind a link, what is missing is not missing in this case.
      if (naming && (await lstat(folder).then((s) => !s.isDirectory(), () => false))) throw new NotPlainFileError(folder);
      return readdir(folder).catch((error: NodeJS.ErrnoException) => {
        if (naming && error.code !== 'ENOENT') throw isReadFault(error) ? new UnreadableError(folder) : error;
        return [] as string[];
      });
    },
    read: (name) =>
      readPlainFile(join(source, SIGNATURES, name)).catch((error: unknown) => {
        if (naming) throw isReadFault(error) ? new UnreadableError(join(source, SIGNATURES, name)) : error;
        return undefined;
      }),
    keyFile: () => hasKeyFile(source),
    keyFileState: (caseId) => signingKeyFileState(source, caseId),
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
  /** Set if a newer statement is there but was not read: then nobody knows how far the signatures go. */
  readonly newerUnread?: true;
  readonly problems: readonly string[];
  /**
   * Set if this is what a stopped run leaves that gave a case stored in OCFL
   * its key: "case sign" with the same passphrase may finish it.
   */
  readonly canFinish?: true;
  /**
   * The problem that signatures or the key are missing, so it can be said in
   * plain words: a key without a valid statement; a key file although
   * case.json names no key; or a trace of a key in a case without any event.
   */
  readonly finding?: 'no-statement' | 'key-without-field' | 'key-without-event';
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
 *     key-holder line into an "unconfirmed" one. The key file alone is
 *     such a trace, too.
 *   - With "unread" (the check) an error while reading a statement does not
 *     stop the rest. One that is missing or changed confirms nothing; one that
 *     could not be looked at is handed to "unread", and the caller must report
 *     it. Whoever writes leaves "unread" out and is stopped.
 *   - A key without any valid statement is a problem: this tool names a key
 *     only after its first statement is stored, so signatures were removed.
 */
export async function checkPlainSignatures(dir: StatementSource, caseId: string, lines: readonly string[], caseJson: Uint8Array, keyholderSeqs: readonly number[], options: { readonly stored?: boolean; readonly unread?: (name: string, error: unknown) => void } = {}): Promise<PlainSignatureCheck> {
  const signing = plainSigningOf(caseJson);
  const problems: string[] = [];
  const access = statementAccess(dir, options.unread !== undefined);
  // Statements nobody could look at; nothing is claimed that depends on them.
  const unknown = new Set<number>();
  let allUnknown = false;
  const names = async (): Promise<string[]> => {
    if (options.unread === undefined) return access.names();
    return access.names().catch((error: unknown) => {
      allUnknown = true;
      options.unread?.('', error);
      return [];
    });
  };
  const read = async (name: string): Promise<Uint8Array | undefined> => {
    if (options.unread === undefined) return access.read(name);
    return access.read(name).catch((error: unknown) => {
      if (error instanceof UnreadableError || error instanceof NotPlainStoredError || error instanceof NotPlainFileError) {
        unknown.add(Number(STATEMENT_NAME.exec(name)?.[1]));
        options.unread?.(name, error);
      }
      return undefined;
    });
  };
  if (signing === undefined) {
    if (hasSigningField(caseJson)) problems.push('case.json names a signing key of the wrong form');
    const statements = (await names()).filter((n) => STATEMENT_NAME.test(n));
    if (statements.length > 0) problems.push(`case.json names no signing key, but ${statements.length} signature statement(s) exist (was the key removed?)`);
    const trace = access.keyFile();
    // What a stopped run leaves after its statement is stored. Whether the
    // key made that statement shows only with the passphrase.
    const canFinish =
      options.stored === true && trace && !hasSigningField(caseJson) && keyholderSeqs.length === 0 && statements.length === 1 && statements[0] === `${lines.length}.json` &&
      (await access.keyFileState(caseId)) === undefined && namesLastLine(await read(statements[0]), caseId, lines);
    // Statements without a key say it already; one finding is enough.
    if (trace && statements.length === 0) problems.push(lines.length === 0 ? KEY_WITHOUT_EVENT : 'there is a signing key file, but case.json names no signing key: the key was removed, or giving the case a key was cut short');
    return { signedUpTo: 0, unsignedAfter: lines.length, problems, ...(canFinish ? { canFinish: true as const } : {}), ...(trace ? { finding: lines.length === 0 ? ('key-without-event' as const) : ('key-without-field' as const) } : {}), ...(keyholderSeqs.length === 0 ? {} : { unconfirmedRegister: keyholderSeqs }) };
  }
  const valid = new Map<number, LogStatement>();
  let leftovers = 0;
  for (const name of await names()) {
    const match = STATEMENT_NAME.exec(name);
    if (match === null) continue;
    const n = Number(match[1]);
    const statement = await readStatement(await read(name), signing.publicKey);
    const fits = statement !== undefined && statement.caseId === caseId && statement.seq === n && n <= lines.length && sha(lines[n - 1] as string) === statement.lineSha256;
    if (fits) valid.set(n, statement);
    // In OCFL storage a statement is written in the same version as its
    // line (or by the sign step), never before it: one for an existing
    // line that does not fit was put there, not left by a stopped run. The
    // storage check reports it as a file that belongs to no line (which
    // also stops every write); it is not counted as a leftover here.
    else if (!unknown.has(n) && !(options.stored === true && n <= lines.length)) leftovers += 1;
  }
  const newest = Math.max(0, ...valid.keys());
  const maybeNewer = allUnknown || [...unknown].some((n) => n > newest);
  if (newest === 0 && !maybeNewer) problems.push('the case has a signing key but no valid signature: signatures are missing or were removed');
  if (newest > 0 && !maybeNewer && valid.get(newest)?.caseJsonSha256 !== sha(caseJson)) problems.push('case.json changed after the last signature');
  for (const seq of keyholderSeqs) if (!allUnknown && !unknown.has(seq) && valid.get(seq)?.purpose !== 'keyholder-line') problems.push(`line ${seq}: a key-holder line without its signature`);
  return { fingerprint: fingerprintOf(caseId, signing), signedUpTo: newest, unsignedAfter: lines.length - newest, problems, ...(maybeNewer ? { newerUnread: true as const } : {}), ...(newest > 0 || maybeNewer ? {} : { finding: 'no-statement' as const }), ...(leftovers === 0 ? {} : { leftovers }) };
}

/**
 * What: Tells whether a statement says of itself that it confirms the state
 *   of this case up to its last line.
 * Why: Only then can "case sign" finish the key it was made with.
 * Security/quality: Chooses an advice only, so the signature is not looked at
 *   (the key is not known yet); finishSigningKey checks everything.
 */
function namesLastLine(bytes: Uint8Array | undefined, caseId: string, lines: readonly string[]): boolean {
  try {
    const { statement } = JSON.parse(new TextDecoder().decode(bytes)) as SignedLogStatement;
    return statement.purpose === 'state' && statement.caseId === caseId && statement.seq === lines.length && statement.lineSha256 === sha(lines[lines.length - 1] as string);
  } catch {
    return false;
  }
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
