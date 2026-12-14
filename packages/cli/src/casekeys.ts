/**
 * What: Keys and key envelopes for encrypted case files (format 2): every
 *   file is encrypted only symmetrically, with its own random 256-bit file
 *   key; small envelopes make that key reachable through the ways the user
 *   chose: a symmetric case key, an age post-quantum recipient, a Classic
 *   McEliece recipient, or both public kinds together.
 * Why: Users asked for encryption that resists quantum computers and does
 *   not depend on lattice problems alone. Symmetric encryption with 256-bit
 *   keys needs neither; "pq+mce" envelopes need both a lattice break and a
 *   code-based break to open; Classic McEliece has half a century of stable
 *   cryptanalysis.
 * Security/quality:
 *   - Data: age with a scrypt "passphrase" that is the random file key, so
 *     each file stays readable with the age program and its key.
 *   - "pq+mce": the file key is split with XOR into two halves; one goes to
 *     the age recipient, one is sealed with the Classic McEliece session key
 *     (ChaCha20-Poly1305 with a fresh nonce). Either half alone reveals
 *     nothing.
 *   - Classic McEliece runs through the libmceliece programs (6960119
 *     parameters, recommended for long-term security), with fixed argument
 *     lists and keys passed only through file descriptors, never on the
 *     command line or in files of their own.
 *   - Key files are written new with mode 0600; secrets are never printed.
 */
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { Decrypter, Encrypter, generateHybridIdentity, identityToRecipient } from 'age-encryption';

/** Parameter set of Classic McEliece used for all keys. */
export const MCE_SET = 'mceliece6960119';
const MCE_PUBLIC_BYTES = 1047319;
const MCE_SECRET_BYTES = 13948;
const MCE_CIPHERTEXT_BYTES = 194;

/** A public way to reach file keys. */
export type PublicRecipient =
  | { readonly kind: 'pq'; readonly pq: string }
  | { readonly kind: 'mce'; readonly mce: Uint8Array }
  | { readonly kind: 'pq+mce'; readonly pq: string; readonly mce: Uint8Array };

/** What can open file keys. */
export interface OpeningKeys {
  /** The case key (format "ptp-ck1-…"). */
  readonly caseKey?: string;
  readonly pqIdentities?: readonly string[];
  readonly mceSecretKeys?: readonly Uint8Array[];
  /** Opens age data through an outside program (hardware tokens). */
  readonly pqExternal?: (data: Uint8Array) => Promise<Uint8Array>;
}

/** One envelope list of a file. */
export interface Envelope {
  readonly schema: 'print-to-pdf/case-file-keys';
  readonly schemaVersion: 1;
  readonly file: string;
  /** File key sealed with the case key (age scrypt), Base64. */
  readonly caseKey?: string;
  readonly recipients: ReadonlyArray<{ readonly id: string; readonly kind: PublicRecipient['kind']; readonly pq?: string; readonly mce?: { readonly ct: string; readonly box: string } }>;
}

/** Why a key step failed. */
export class KeyError extends Error {
  readonly reason: 'no-mceliece' | 'mceliece-failed' | 'bad-key' | 'no-way';
  constructor(reason: KeyError['reason'], message: string) {
    super(message);
    this.name = 'KeyError';
    this.reason = reason;
  }
}

const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64');
const unb64 = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'base64'));
const te = new TextEncoder();
const td = new TextDecoder();

/** A new random 256-bit key as text (prefix names its use). */
export function newKey(prefix: 'ptp-ck1-' | 'ptp-fk1-'): string {
  return `${prefix}${randomBytes(32).toString('base64url')}`;
}

/**
 * What: Encrypts bytes with age using a passphrase.
 * Why: The only age mode without public-key cryptography.
 * Security/quality: Random 256-bit keys need no slow key stretching, so a
 *   low scrypt work factor is used for them; human passphrases get age's
 *   default.
 */
export async function lockWithKey(data: Uint8Array, key: string, random: boolean): Promise<Uint8Array> {
  const e = new Encrypter();
  e.setPassphrase(key);
  if (random) e.setScryptWorkFactor(10);
  return e.encrypt(data);
}

/** Decrypts bytes with age using a passphrase. */
export async function openWithKey(data: Uint8Array, key: string): Promise<Uint8Array> {
  const d = new Decrypter();
  d.addPassphrase(key);
  return d.decrypt(data);
}

/** Directory of the libmceliece programs (environment or PATH). */
function mceProgram(name: 'keypair' | 'enc' | 'dec', env: NodeJS.ProcessEnv): string {
  const dir = env['PRINT_TO_PDF_MCELIECE_DIR'];
  return dir === undefined || dir === '' ? `${MCE_SET}-${name}` : join(dir, `${MCE_SET}-${name}`);
}

/**
 * What: Runs one libmceliece program with data on chosen file descriptors.
 * Why: The programs read and write keys only through numbered descriptors.
 * Security/quality:
 *   - Fixed program and argument list (none), 60-second limit.
 *   - Each output is capped at its expected size; a program that writes
 *     more is stopped at once.
 *   - The child gets a minimal environment (search path and library path
 *     only), so secrets passed as environment references never reach it,
 *     and runs in the root folder, so no library is picked up from the
 *     current folder.
 */
async function runFds(program: string, inputs: Readonly<Record<number, Uint8Array>>, outputs: Readonly<Record<number, number>>, env: NodeJS.ProcessEnv): Promise<Record<number, Uint8Array>> {
  const outFds = Object.keys(outputs).map(Number);
  const top = Math.max(2, ...Object.keys(inputs).map(Number), ...outFds);
  const stdio: Array<'pipe' | 'ignore'> = Array.from({ length: top + 1 }, (_, i) => (i in inputs || outFds.includes(i) || i === 2 ? 'pipe' : 'ignore'));
  return new Promise((resolve, reject) => {
    let child;
    try {
      // A locally built libmceliece keeps its library next to its programs.
      const dir = env['PRINT_TO_PDF_MCELIECE_DIR'];
      const lib = dir === undefined || dir === '' ? {} : { DYLD_LIBRARY_PATH: join(dir, '..', 'lib'), LD_LIBRARY_PATH: join(dir, '..', 'lib') };
      const base = env['PATH'] === undefined ? {} : { PATH: env['PATH'] };
      child = spawn(program, [], { stdio, env: { ...base, ...lib }, cwd: '/', timeout: 60_000 });
    } catch {
      reject(new KeyError('no-mceliece', program));
      return;
    }
    const chunks: Record<number, Buffer[]> = {};
    let tooMuch = false;
    for (const fd of outFds) {
      chunks[fd] = [];
      let size = 0;
      const stream = child.stdio[fd] as NodeJS.ReadableStream | null;
      stream?.on('data', (c: Buffer) => {
        size += c.length;
        if (size > (outputs[fd] ?? 0)) {
          tooMuch = true;
          child.kill('SIGKILL');
          return;
        }
        (chunks[fd] as Buffer[]).push(c);
      });
    }
    child.stdio[2]?.on('data', () => undefined);
    // A missing or failing program closes its pipes; such stream errors are
    // reported through the child's own exit, never thrown.
    for (const stream of child.stdio) (stream as NodeJS.EventEmitter | null)?.on('error', () => undefined);
    child.on('spawn', () => {
      for (const [fd, data] of Object.entries(inputs)) {
        const stream = child.stdio[Number(fd)] as NodeJS.WritableStream | null;
        stream?.end(Buffer.from(data));
      }
    });
    child.on('error', (error: NodeJS.ErrnoException) => reject(new KeyError(error.code === 'ENOENT' ? 'no-mceliece' : 'mceliece-failed', program)));
    child.on('close', (code) => {
      if (tooMuch) reject(new KeyError('mceliece-failed', `${program} wrote too much`));
      else if (code !== 0) reject(new KeyError('mceliece-failed', `${program} exit ${String(code)}`));
      else resolve(Object.fromEntries(outFds.map((fd) => [fd, new Uint8Array(Buffer.concat(chunks[fd] ?? []))])));
    });
  });
}

/** Makes a Classic McEliece key pair. */
export async function mceKeypair(env: NodeJS.ProcessEnv = process.env): Promise<{ publicKey: Uint8Array; secretKey: Uint8Array }> {
  const out = await runFds(mceProgram('keypair', env), {}, { 5: MCE_PUBLIC_BYTES, 9: MCE_SECRET_BYTES }, env);
  const publicKey = out[5] as Uint8Array;
  const secretKey = out[9] as Uint8Array;
  if (publicKey.length !== MCE_PUBLIC_BYTES || secretKey.length !== MCE_SECRET_BYTES) throw new KeyError('mceliece-failed', 'key sizes');
  return { publicKey, secretKey };
}

/** Encapsulates: a fresh session key and its ciphertext for a public key. */
async function mceEnc(publicKey: Uint8Array, env: NodeJS.ProcessEnv): Promise<{ ct: Uint8Array; ss: Uint8Array }> {
  if (publicKey.length !== MCE_PUBLIC_BYTES) throw new KeyError('bad-key', 'McEliece public key size');
  const out = await runFds(mceProgram('enc', env), { 4: publicKey }, { 1: MCE_CIPHERTEXT_BYTES, 7: 32 }, env);
  const ct = out[1] as Uint8Array;
  const ss = out[7] as Uint8Array;
  if (ct.length !== MCE_CIPHERTEXT_BYTES || ss.length !== 32) throw new KeyError('mceliece-failed', 'encapsulation sizes');
  return { ct, ss };
}

/** Decapsulates a ciphertext with a secret key. */
async function mceDec(ct: Uint8Array, secretKey: Uint8Array, env: NodeJS.ProcessEnv): Promise<Uint8Array> {
  // Sizes are checked before the secret key leaves this process.
  if (ct.length !== MCE_CIPHERTEXT_BYTES) throw new KeyError('bad-key', 'McEliece ciphertext size');
  if (secretKey.length !== MCE_SECRET_BYTES) throw new KeyError('bad-key', 'McEliece secret key size');
  const out = await runFds(mceProgram('dec', env), { 0: ct, 8: secretKey }, { 7: 32 }, env);
  const ss = out[7] as Uint8Array;
  if (ss.length !== 32) throw new KeyError('mceliece-failed', 'decapsulation size');
  return ss;
}

/** SHA-256 hex of a recipient (identifies envelopes without the key). */
export function recipientId(r: PublicRecipient): string {
  const h = createHash('sha256').update(r.kind);
  if (r.kind !== 'mce') h.update(r.pq);
  if (r.kind !== 'pq') h.update(r.mce);
  return h.digest('hex');
}

/**
 * What: Seals a file key to one public recipient.
 * Why: Used when the case key is not at hand, e.g. capturing on the road.
 * Security/quality: "pq+mce" splits the key with XOR; each half alone is
 *   uniformly random.
 */
async function sealTo(fileKey: string, r: PublicRecipient, env: NodeJS.ProcessEnv): Promise<Envelope['recipients'][number]> {
  const id = recipientId(r);
  const keyBytes = te.encode(fileKey);
  let pqPart = keyBytes;
  let mcePart = keyBytes;
  if (r.kind === 'pq+mce') {
    const mask = new Uint8Array(randomBytes(keyBytes.length));
    pqPart = mask;
    mcePart = keyBytes.map((b, i) => b ^ (mask[i] as number));
  }
  const out: { id: string; kind: PublicRecipient['kind']; pq?: string; mce?: { ct: string; box: string } } = { id, kind: r.kind };
  if (r.kind !== 'mce') {
    const e = new Encrypter();
    e.addRecipient(r.pq);
    out.pq = b64(await e.encrypt(pqPart));
  }
  if (r.kind !== 'pq') {
    const { ct, ss } = await mceEnc(r.mce, env);
    const nonce = new Uint8Array(randomBytes(12));
    out.mce = { ct: b64(ct), box: b64(new Uint8Array([...nonce, ...chacha20poly1305(ss, nonce).encrypt(mcePart)])) };
  }
  return out;
}

/**
 * What: Encrypts one file and makes its envelopes.
 * Why: One call per file keeps every file independent.
 * Security/quality: A fresh file key per file; the envelope never holds it
 *   in plain form.
 */
export async function lockFile(name: string, data: Uint8Array, ways: { readonly caseKey?: string; readonly recipients: readonly PublicRecipient[] }, env: NodeJS.ProcessEnv = process.env): Promise<{ cipher: Uint8Array; envelope: Envelope }> {
  if (ways.caseKey === undefined && ways.recipients.length === 0) throw new KeyError('no-way', name);
  const fileKey = newKey('ptp-fk1-');
  const cipher = await lockWithKey(data, fileKey, true);
  const envelope: Envelope = {
    schema: 'print-to-pdf/case-file-keys',
    schemaVersion: 1,
    file: name,
    ...(ways.caseKey === undefined ? {} : { caseKey: b64(await lockWithKey(te.encode(fileKey), ways.caseKey, true)) }),
    recipients: await Promise.all(ways.recipients.map((r) => sealTo(fileKey, r, env))),
  };
  return { cipher, envelope };
}

/**
 * What: Finds the file key in an envelope with the keys given.
 * Why: Opening tries every way the user holds.
 * Security/quality: "pq+mce" needs both halves; a failing way is skipped
 *   and the next tried; nothing is printed.
 */
export async function fileKeyOf(envelope: Envelope, keys: OpeningKeys, env: NodeJS.ProcessEnv = process.env): Promise<string | undefined> {
  if (envelope.caseKey !== undefined && keys.caseKey !== undefined) {
    try {
      return td.decode(await openWithKey(unb64(envelope.caseKey), keys.caseKey));
    } catch {
      // try the other ways
    }
  }
  const pqOpen = async (data: string): Promise<Uint8Array | undefined> => {
    for (const id of keys.pqIdentities ?? []) {
      try {
        const d = new Decrypter();
        d.addIdentity(id);
        return await d.decrypt(unb64(data));
      } catch {
        // next identity
      }
    }
    if (keys.pqExternal !== undefined) {
      try {
        return await keys.pqExternal(unb64(data));
      } catch {
        // not this way
      }
    }
    return undefined;
  };
  const mceOpen = async (box: { ct: string; box: string }): Promise<Uint8Array | undefined> => {
    for (const sk of keys.mceSecretKeys ?? []) {
      try {
        const ss = await mceDec(unb64(box.ct), sk, env);
        const all = unb64(box.box);
        return chacha20poly1305(ss, all.slice(0, 12)).decrypt(all.slice(12));
      } catch (error) {
        // A missing program is not a wrong key: say so instead of trying on.
        if (error instanceof KeyError && error.reason === 'no-mceliece') throw error;
      }
    }
    return undefined;
  };
  for (const r of envelope.recipients) {
    const a = r.pq === undefined ? undefined : await pqOpen(r.pq);
    const b = r.mce === undefined ? undefined : await mceOpen(r.mce);
    if (r.kind === 'pq' && a !== undefined) return td.decode(a);
    if (r.kind === 'mce' && b !== undefined) return td.decode(b);
    if (r.kind === 'pq+mce' && a !== undefined && b !== undefined && a.length === b.length) return td.decode(a.map((x, i) => x ^ (b[i] as number)));
  }
  return undefined;
}

/** Key file contents (secret part), as written by makeKeyFiles. */
interface SecretKeyFile {
  readonly schema: 'print-to-pdf/case-key';
  readonly schemaVersion: 1;
  readonly kind: PublicRecipient['kind'];
  readonly pq?: string;
  readonly mce?: string;
}

/** Public recipient file contents. */
interface PublicKeyFile {
  readonly schema: 'print-to-pdf/case-recipient';
  readonly schemaVersion: 1;
  readonly kind: PublicRecipient['kind'];
  readonly pq?: string;
  readonly mce?: string;
}

/**
 * What: Makes a new key of the chosen kind: a secret key file (mode 0600)
 *   and a public recipient file to pass on.
 * Why: Users need keys without extra knowledge; "pq+mce" pairs both kinds.
 * Security/quality: Both files must not exist yet; the secret file is
 *   readable only by the user.
 */
export async function makeKeyFiles(path: string, kind: PublicRecipient['kind'], env: NodeJS.ProcessEnv = process.env): Promise<{ publicFile: string; id: string }> {
  const made = await makeKey(kind, env);
  const publicFile = `${path}.pub`;
  await writeFile(path, `${made.secret}\n`, { flag: 'wx', mode: 0o600 });
  await writeFile(publicFile, `${JSON.stringify(publicFileOf(made.recipient))}\n`, { flag: 'wx', mode: 0o644 });
  return { publicFile, id: recipientId(made.recipient) };
}

/**
 * What: Makes a new key of the chosen kind in memory: the secret key file
 *   text and the public recipient.
 * Why: Used for key files and for the case's own recipient.
 * Security/quality: The secret text never leaves the caller.
 */
export async function makeKey(kind: PublicRecipient['kind'], env: NodeJS.ProcessEnv = process.env): Promise<{ secret: string; recipient: PublicRecipient }> {
  const pqId = kind === 'mce' ? undefined : await generateHybridIdentity();
  const pqPub = pqId === undefined ? undefined : await identityToRecipient(pqId);
  const mce = kind === 'pq' ? undefined : await mceKeypair(env);
  const secret: SecretKeyFile = { schema: 'print-to-pdf/case-key', schemaVersion: 1, kind, ...(pqId === undefined ? {} : { pq: pqId }), ...(mce === undefined ? {} : { mce: b64(mce.secretKey) }) };
  const pub: PublicKeyFile = { schema: 'print-to-pdf/case-recipient', schemaVersion: 1, kind, ...(pqPub === undefined ? {} : { pq: pqPub }), ...(mce === undefined ? {} : { mce: b64(mce.publicKey) }) };
  return { secret: JSON.stringify(secret), recipient: parseRecipient(JSON.stringify(pub)) };
}

/** The public file form of a recipient (as kept in an encrypted case). */
export function publicFileOf(r: PublicRecipient): PublicKeyFile {
  return { schema: 'print-to-pdf/case-recipient', schemaVersion: 1, kind: r.kind, ...(r.kind === 'mce' ? {} : { pq: r.pq }), ...(r.kind === 'pq' ? {} : { mce: b64(r.mce) }) };
}

/**
 * What: Reads a public recipient: an age post-quantum recipient string or
 *   a recipient file made by makeKeyFiles.
 * Why: Users pass recipients as text or as files.
 * Security/quality: Only post-quantum age recipients and McEliece keys of
 *   the exact size are accepted.
 */
export function parseRecipient(text: string): PublicRecipient {
  const t = text.trim();
  if (/^age1(tag)?pq1[0-9a-z]+$/u.test(t)) return { kind: 'pq', pq: t };
  let f: PublicKeyFile;
  try {
    f = JSON.parse(t) as PublicKeyFile;
  } catch {
    throw new KeyError('bad-key', t.slice(0, 12));
  }
  if (f.schema !== 'print-to-pdf/case-recipient') throw new KeyError('bad-key', 'not a recipient file');
  const mce = f.mce === undefined ? undefined : unb64(f.mce);
  if (mce !== undefined && mce.length !== MCE_PUBLIC_BYTES) throw new KeyError('bad-key', 'McEliece key size');
  if (f.pq !== undefined && !/^age1(tag)?pq1[0-9a-z]+$/u.test(f.pq)) throw new KeyError('bad-key', 'age recipient');
  if (f.kind === 'pq' && f.pq !== undefined) return { kind: 'pq', pq: f.pq };
  if (f.kind === 'mce' && mce !== undefined) return { kind: 'mce', mce };
  if (f.kind === 'pq+mce' && f.pq !== undefined && mce !== undefined) return { kind: 'pq+mce', pq: f.pq, mce };
  throw new KeyError('bad-key', 'incomplete recipient file');
}

/**
 * What: Reads secret keys: an age identity string or a key file.
 * Why: Opening accepts both forms.
 * Security/quality: The contents are never echoed in errors.
 */
export function parseSecret(text: string): OpeningKeys {
  const t = text.trim();
  if (t.startsWith('AGE-SECRET-KEY-PQ-1')) return { pqIdentities: [t] };
  if (t.startsWith('ptp-ck1-')) return { caseKey: t };
  let f: SecretKeyFile;
  try {
    f = JSON.parse(t) as SecretKeyFile;
  } catch {
    throw new KeyError('bad-key', 'not a key');
  }
  if (f.schema !== 'print-to-pdf/case-key') throw new KeyError('bad-key', 'not a key file');
  const mce = f.mce === undefined ? undefined : unb64(f.mce);
  if (mce !== undefined && mce.length !== MCE_SECRET_BYTES) throw new KeyError('bad-key', 'McEliece secret key size');
  return { ...(f.pq === undefined ? {} : { pqIdentities: [f.pq] }), ...(mce === undefined ? {} : { mceSecretKeys: [mce] }) };
}

/** Joins several sets of opening keys. */
export function joinKeys(...sets: readonly OpeningKeys[]): OpeningKeys {
  const caseKey = sets.map((s) => s.caseKey).find((k) => k !== undefined);
  const pqExternal = sets.map((s) => s.pqExternal).find((f) => f !== undefined);
  return {
    ...(caseKey === undefined ? {} : { caseKey }),
    pqIdentities: sets.flatMap((s) => s.pqIdentities ?? []),
    mceSecretKeys: sets.flatMap((s) => s.mceSecretKeys ?? []),
    ...(pqExternal === undefined ? {} : { pqExternal }),
  };
}
