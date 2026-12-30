/**
 * The device key of this computer and the signatures it puts next to the
 * lines it writes.
 *
 * What: Makes, unlocks and uses one SLH-DSA-SHA2-128s key pair per device
 *   (configuration folder: "device/device.json" public, "device/secret.age"
 *   locked with a passphrase); signs custody and case log lines and checks
 *   such signatures.
 * Why: The chain of custody should show on which device each step was
 *   done, so a lost or stolen device can be blocked without throwing away
 *   what it did before.
 * Security/quality:
 *   - The secret half is only ever on disk encrypted with the user's
 *     passphrase (age scrypt, default work factor); folder 0700, files
 *     0600, created new, never overwritten.
 *   - Signature files are written before the line they sign; if writing
 *     the line fails with an error, the signature is removed again, and a
 *     leftover of a stopped run is moved aside by the next write.
 *   - A signature proves the device, not the person at it.
 */

import { createHash, randomUUID } from 'node:crypto';
import { chmod, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { slh_dsa_sha2_128s as slh } from '@noble/post-quantum/slh-dsa.js';
import {
  DEVICE_ALG,
  DEVICE_SCHEMA,
  DEVICE_SIGNATURE_SCHEMA,
  deviceRecordProblem,
  deviceSignatureProblem,
  deviceSignedText,
  isDeviceId,
  type DeviceRecord,
  type DeviceSignature,
} from '@print-to-pdf/core';
import { lockWithKey, openWithKey } from './casekeys.ts';
import { base32, configDir, publicKeyOfSecret } from './casesign.ts';
import { moveAside } from './plainsign.ts';
import { readFollowed } from './plainfile.ts';

/** Folder of the device signatures of a case log's lines. */
export const CASE_SIGNATURE_FOLDER = 'case-log-signatures';
/** Environment variable that may hold a reference to the passphrase. */
export const DEVICE_PASSPHRASE_ENV = 'PRINT_TO_PDF_DEVICE_PASSPHRASE';
/** Shortest passphrase accepted for a device key. */
export const MIN_DEVICE_PASSPHRASE = 12;

/** Why a device step failed. */
export type DeviceErrorReason = 'exists' | 'none' | 'weak-passphrase' | 'wrong-passphrase' | 'damaged' | 'bad-file';

/** A device step that cannot be done; the message names the file. */
export class DeviceError extends Error {
  readonly reason: DeviceErrorReason;
  constructor(reason: DeviceErrorReason, message: string) {
    super(message);
    this.reason = reason;
    this.name = 'DeviceError';
  }
}

/** An unlocked device key, kept in memory for one run. */
export interface DeviceKey {
  readonly record: DeviceRecord;
  readonly secretKey: Uint8Array;
}

/** The encrypted content of secret.age. */
interface DeviceSecret {
  readonly schema: 'print-to-pdf/device-key';
  readonly schemaVersion: 1;
  readonly deviceId: string;
  readonly publicKey: string;
  readonly secretKey: string;
}

const sha = (data: string | Uint8Array): string => createHash('sha256').update(data).digest('hex');
const b64 = (data: Uint8Array): string => Buffer.from(data).toString('base64');
const unb64 = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, 'base64'));

/**
 * What: Paths of the device files in the configuration folder.
 * Why: Making, reading and unlocking the key use the same places.
 * Security/quality: In the user's own configuration folder, never inside
 *   a case or on the medium that holds one.
 */
export function devicePaths(env: NodeJS.ProcessEnv = process.env): { folder: string; record: string; secret: string } {
  const folder = join(configDir(env), 'device');
  return { folder, record: join(folder, 'device.json'), secret: join(folder, 'secret.age') };
}

/**
 * What: The fingerprint of a device: identifier, method and public key,
 *   hashed and written as 8 groups of 4 letters or digits.
 * Why: Key holders compare it (read out, from paper) before they register
 *   a device, so the registration is deliberate and of the right key.
 * Security/quality: Domain-separated SHA-256, 160 bits shown; a different
 *   prefix from case fingerprints, so the two can never be confused.
 */
export function deviceFingerprint(record: Pick<DeviceRecord, 'deviceId' | 'alg' | 'publicKey'>): string {
  const digest = createHash('sha256').update(`print-to-pdf/device-fingerprint\n${record.deviceId}\n${record.alg}\n${record.publicKey}`).digest();
  const text = base32(new Uint8Array(digest)).slice(0, 32);
  return `ptp-dfp1-${text.match(/.{4}/gu)?.join('-') ?? text}`;
}

/**
 * What: Makes the device key of this computer.
 * Why: "print-to-pdf device init"; done once per device.
 * Security/quality: Refuses when a key exists (never replaces one) and
 *   passphrases shorter than MIN_DEVICE_PASSPHRASE characters. The secret
 *   file is written before the public record, so a half-made device never
 *   looks usable.
 */
export async function createDevice(passphrase: string, env: NodeJS.ProcessEnv = process.env): Promise<DeviceRecord> {
  if ([...passphrase].length < MIN_DEVICE_PASSPHRASE) throw new DeviceError('weak-passphrase', String(MIN_DEVICE_PASSPHRASE));
  const paths = devicePaths(env);
  if ((await readFile(paths.record).then(() => true, () => false)) || (await readFile(paths.secret).then(() => true, () => false))) throw new DeviceError('exists', paths.folder);
  await mkdir(paths.folder, { recursive: true, mode: 0o700 });
  await chmod(paths.folder, 0o700);
  const keys = slh.keygen();
  const deviceId = randomUUID();
  const record: DeviceRecord = { schema: DEVICE_SCHEMA, schemaVersion: 1, deviceId, alg: DEVICE_ALG, publicKey: b64(keys.publicKey) };
  const secret: DeviceSecret = { schema: 'print-to-pdf/device-key', schemaVersion: 1, deviceId, publicKey: record.publicKey, secretKey: b64(keys.secretKey) };
  await writeFile(paths.secret, await lockWithKey(new TextEncoder().encode(JSON.stringify(secret)), passphrase, false), { flag: 'wx', mode: 0o600 });
  try {
    await writeFile(paths.record, `${JSON.stringify(record, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
  } catch (error) {
    await rm(paths.secret, { force: true });
    throw error;
  }
  return record;
}

/**
 * What: Reads the public record of this device, if it has one.
 * Why: To know whether lines must be signed, and to show the fingerprint.
 * Security/quality: A damaged record is an error, never "no device", so a
 *   broken file cannot silently switch signing off.
 */
export async function readDeviceRecord(env: NodeJS.ProcessEnv = process.env): Promise<DeviceRecord | undefined> {
  const paths = devicePaths(env);
  const text = await readFile(paths.record, 'utf8').catch((error: NodeJS.ErrnoException) => {
    if (error.code === 'ENOENT') return undefined;
    throw error;
  });
  if (text === undefined) return undefined;
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new DeviceError('damaged', paths.record);
  }
  if (deviceRecordProblem(value) !== undefined) throw new DeviceError('damaged', paths.record);
  return value as DeviceRecord;
}

/**
 * What: Unlocks the device key with its passphrase.
 * Why: Once per run, before the first line is signed.
 * Security/quality: The opened secret must name the same device and key as
 *   the public record, and the whole key must derive again from its seeds,
 *   so a swapped or hand-made secret file is refused.
 */
export async function unlockDevice(passphrase: string, env: NodeJS.ProcessEnv = process.env): Promise<DeviceKey> {
  const record = await readDeviceRecord(env);
  const paths = devicePaths(env);
  if (record === undefined) throw new DeviceError('none', paths.folder);
  const cipher = await readFile(paths.secret).catch(() => undefined);
  if (cipher === undefined) throw new DeviceError('damaged', paths.secret);
  let plain: Uint8Array;
  try {
    plain = await openWithKey(new Uint8Array(cipher), passphrase);
  } catch {
    throw new DeviceError('wrong-passphrase', paths.secret);
  }
  let secret: DeviceSecret;
  try {
    secret = JSON.parse(new TextDecoder().decode(plain)) as DeviceSecret;
  } catch {
    throw new DeviceError('damaged', paths.secret);
  }
  if (secret.schema !== 'print-to-pdf/device-key' || secret.deviceId !== record.deviceId || secret.publicKey !== record.publicKey || typeof secret.secretKey !== 'string' || publicKeyOfSecret(secret.secretKey) !== record.publicKey) {
    throw new DeviceError('damaged', paths.secret);
  }
  return { record, secretKey: unb64(secret.secretKey) };
}

/**
 * What: Signs one line exactly as it will be written.
 * Why: The signature goes next to the line and names its hash.
 * Security/quality: Takes about 2.5 seconds (SLH-DSA-128s); deterministic
 *   apart from the library's own randomisation.
 */
export function signLine(key: DeviceKey, line: string): DeviceSignature {
  const lineSha256 = sha(line);
  const signature = slh.sign(new TextEncoder().encode(deviceSignedText(key.record.deviceId, lineSha256)), key.secretKey);
  return { schema: DEVICE_SIGNATURE_SCHEMA, schemaVersion: 1, deviceId: key.record.deviceId, alg: DEVICE_ALG, lineSha256, signature: b64(signature) };
}

/** Outcome of checking the signature of one line. */
export type LineSignatureCheck = 'valid' | 'missing' | 'invalid' | 'unknown-device';

/**
 * What: Checks the signature of one line against a device record.
 * Why: Used for chains and case logs alike.
 * Security/quality: Form checks first; the signature must name the line's
 *   own device and the hash of the exact line text.
 */
export function checkLineSignature(line: string, device: string, signature: unknown, record: DeviceRecord | undefined): LineSignatureCheck {
  if (signature === undefined) return 'missing';
  if (deviceSignatureProblem(signature) !== undefined) return 'invalid';
  const sig = signature as DeviceSignature;
  if (sig.deviceId !== device || sig.lineSha256 !== sha(line)) return 'invalid';
  if (record === undefined || record.deviceId !== device) return 'unknown-device';
  try {
    return slh.verify(unb64(sig.signature), new TextEncoder().encode(deviceSignedText(device, sig.lineSha256)), unb64(record.publicKey)) ? 'valid' : 'invalid';
  } catch {
    return 'invalid';
  }
}

/**
 * What: Name of the signature file of line `seq`.
 * Why: Chains and case logs use the same names.
 * Security/quality: Builds a path part from a positive integer only, so
 *   the name can never leave its folder.
 */
export function lineSignatureName(seq: number): string {
  if (!Number.isInteger(seq) || seq < 1) throw new RangeError('Bad line number');
  return `${seq}.dsig`;
}

/**
 * What: Name of a device's public record next to the signatures.
 * Why: The check of a signed line finds the key there without network.
 * Security/quality: Built only from a checked UUID, so the name can never
 *   leave its folder; the record is self-declared until a case register
 *   confirms it.
 */
export function deviceRecordName(deviceId: string): string {
  if (!isDeviceId(deviceId)) throw new RangeError('Bad device identifier');
  return `device-${deviceId}.json`;
}

/**
 * What: Reads the signature of line `seq` and the record of a device from
 *   a signature folder.
 * Why: The checks of chains and case logs read both the same way.
 * Security/quality: Unreadable or unparsable files count as absent; the
 *   form is checked by checkLineSignature.
 */
export async function readLineSignature(folder: string | ((name: string) => Promise<Uint8Array | undefined>), seq: number, deviceId: string): Promise<{ signature?: unknown; record?: DeviceRecord }> {
  const readName = typeof folder === 'string' ? (name: string) => readFollowed(join(folder, name)).catch(() => undefined) : folder;
  const parse = async (name: string): Promise<unknown> => {
    const bytes = await readName(name);
    const text = bytes === undefined ? undefined : new TextDecoder().decode(bytes);
    if (text === undefined) return undefined;
    try {
      return JSON.parse(text) as unknown;
    } catch {
      return null;
    }
  };
  const signature = await parse(lineSignatureName(seq));
  const record = isDeviceId(deviceId) ? await parse(deviceRecordName(deviceId)) : undefined;
  return { ...(signature === undefined ? {} : { signature }), ...(record === undefined || deviceRecordProblem(record) !== undefined ? {} : { record: record as DeviceRecord }) };
}

/**
 * The device that signs lines in this run, if any. Set once by the command
 * line after unlocking (setActiveDevice), read where lines are written.
 */
let active: DeviceKey | undefined;

/**
 * What: Sets or clears the device that signs lines in this run.
 * Why: Lines are written in many places (capture, custody, case); one
 *   setting at the start of a run reaches all of them.
 * Security/quality: The command line sets it only after unlockDevice;
 *   tests clear it after use.
 */
export function setActiveDevice(key: DeviceKey | undefined): void {
  active = key;
}

/**
 * What: The device that signs lines in this run, if any.
 * Why: Read where lines are written and where revoked devices are refused.
 * Security/quality: Holds the unlocked key in memory for this run only.
 */
export function activeDevice(): DeviceKey | undefined {
  return active;
}

/**
 * What: Writes the signature of a line (and the device's record) into a
 *   signature folder, then runs `write` for the line itself.
 * Why: One way for every place that appends a signed line.
 * Security/quality:
 *   - If writing the line fails with an error, the signature is removed
 *     again. A run stopped in between leaves a signature behind; the next
 *     write moves such a leftover aside (never overwrites it in place), so
 *     a stopped run cannot block the chain or the case.
 *   - A record file of this device that does not hold this device's
 *     record (put there by someone else) is moved aside as well, so the
 *     device's own lines stay checkable.
 *   - Without an active device, only `write` runs.
 */
export async function withLineSignature(folder: string, seq: number, line: string, write: () => Promise<void>): Promise<void> {
  const key = active;
  if (key === undefined) {
    await write();
    return;
  }
  await mkdir(folder, { recursive: true, mode: 0o755 });
  const recordFile = join(folder, deviceRecordName(key.record.deviceId));
  const recordText = `${JSON.stringify(key.record, null, 2)}\n`;
  const present = await readFile(recordFile, 'utf8').catch(() => undefined);
  if (present !== undefined && present !== recordText) await moveAside(recordFile);
  if (present !== recordText) await writeFile(recordFile, recordText, { flag: 'wx', mode: 0o644 });
  const sigFile = join(folder, lineSignatureName(seq));
  await moveAside(sigFile);
  await writeFile(sigFile, `${JSON.stringify(signLine(key, line))}\n`, { flag: 'wx', mode: 0o644 });
  try {
    await write();
  } catch (error) {
    await rm(sigFile, { force: true });
    throw error;
  }
}
