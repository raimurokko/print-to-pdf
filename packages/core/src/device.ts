/**
 * Devices: the public record of a device key, the signature a device puts
 * next to each line it writes, and the device register of a case.
 *
 * What: Forms, shape checks and the rules that decide whether a line signed
 *   by a device counts (registered, revoked, stamped before revocation).
 * Why: The chain of custody should say not only who acted but on which
 *   device; a lost device must be blockable without throwing away what it
 *   did before. The cryptography itself lives in the command-line package;
 *   this module stays free of keys and files so the rules can be checked
 *   anywhere.
 * Security/quality: Every value read from disk is checked for form before
 *   use; the register is rebuilt from the case log only, never taken from
 *   elsewhere. A signature proves the device, not the person at it.
 */

/** Schema name of a device's public record. */
export const DEVICE_SCHEMA = 'print-to-pdf/device';
/** Schema name of the signature file next to a signed line. */
export const DEVICE_SIGNATURE_SCHEMA = 'print-to-pdf/device-signature';
/** The only signature method for devices (hash-based, FIPS 205). */
export const DEVICE_ALG = 'slh-dsa-sha2-128s';
/** What a device is used for (several are allowed). */
export const DEVICE_KINDS = ['capture', 'case-keeping', 'custody-store', 'review'] as const;
export type DeviceKind = (typeof DEVICE_KINDS)[number];
/** Why a device was blocked. */
export const REVOKE_REASONS = ['lost', 'retired', 'compromised', 'other'] as const;
export type RevokeReason = (typeof REVOKE_REASONS)[number];

/** Public record of a device key, as exported for registration. */
export interface DeviceRecord {
  readonly schema: typeof DEVICE_SCHEMA;
  readonly schemaVersion: 1;
  /** Random UUID made with the key. */
  readonly deviceId: string;
  readonly alg: typeof DEVICE_ALG;
  /** Base64 of the 32-byte public key. */
  readonly publicKey: string;
}

/** Signature of one line, kept as "<seq>.dsig" next to the line's stamps. */
export interface DeviceSignature {
  readonly schema: typeof DEVICE_SIGNATURE_SCHEMA;
  readonly schemaVersion: 1;
  readonly deviceId: string;
  readonly alg: typeof DEVICE_ALG;
  /** SHA-256 of the exact line text that was signed. */
  readonly lineSha256: string;
  /** Base64 of the signature over deviceSignedText(deviceId, lineSha256). */
  readonly signature: string;
}

/** A device as named by a "device-added" case event. */
export interface RegisteredDeviceEntry {
  readonly deviceId: string;
  readonly alg: typeof DEVICE_ALG;
  readonly publicKey: string;
  readonly kinds: readonly DeviceKind[];
  /** Short name such as "Phone A"; no names that give people away. */
  readonly label?: string;
}

/** A device in the register after reading the whole log. */
export interface RegisteredDevice extends RegisteredDeviceEntry {
  /** Person the key holders named for the device, if any. */
  readonly person?: string;
  readonly addedSeq: number;
  readonly addedAt: string;
  readonly revoked?: { readonly seq: number; readonly at: string; readonly reason: RevokeReason };
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const HEX64 = /^[0-9a-f]{64}$/u;
const B64_32 = /^[A-Za-z0-9+/]{43}=$/u;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/u;
/** Length of an SLH-DSA-SHA2-128s signature in bytes. */
export const DEVICE_SIGNATURE_BYTES = 7856;

/**
 * What: Tells whether a value is a device identifier (lower-case UUID).
 * Why: Identifiers end up in file names and signed text.
 * Security/quality: Exact pattern, so nothing else reaches a path.
 */
export function isDeviceId(value: unknown): value is string {
  return typeof value === 'string' && UUID.test(value);
}

/**
 * What: The exact text a device signs for one line.
 * Why: Domain separation, so a device signature can never be reused as a
 *   case statement signature or the other way round, and it is bound to
 *   the device that made it.
 * Security/quality: Only fixed-form values go in (UUID, hex).
 */
export function deviceSignedText(deviceId: string, lineSha256: string): string {
  if (!isDeviceId(deviceId) || !HEX64.test(lineSha256)) throw new TypeError('Bad device or line hash');
  return `print-to-pdf/device-signature\n${deviceId}\n${lineSha256}`;
}

/**
 * What: Keys of an object, if it is a plain object.
 * Why: The form checks compare key sets exactly.
 * Security/quality: Arrays and null are not objects here, so a value of
 *   the wrong kind never passes as an empty record.
 */
function keysOf(value: unknown): string[] | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? Object.keys(value) : undefined;
}

/**
 * What: Checks the form of a device's public record.
 * Why: The record is read from files that anyone with write access could
 *   have changed; a wrong form must never reach the signature check.
 * Security/quality: Exact key set, UUID, method and 32-byte key. Returns a
 *   short English reason or undefined.
 */
export function deviceRecordProblem(value: unknown): string | undefined {
  const keys = keysOf(value);
  if (keys === undefined) return 'not an object';
  const v = value as Record<string, unknown>;
  if (keys.some((k) => !['schema', 'schemaVersion', 'deviceId', 'alg', 'publicKey'].includes(k))) return 'unknown field';
  if (v.schema !== DEVICE_SCHEMA || v.schemaVersion !== 1) return 'wrong schema';
  if (!isDeviceId(v.deviceId)) return 'bad device identifier';
  if (v.alg !== DEVICE_ALG) return 'unknown signature method';
  if (typeof v.publicKey !== 'string' || !B64_32.test(v.publicKey)) return 'bad public key';
  return undefined;
}

/**
 * What: Checks the form of a signature file.
 * Why: Same reason as for the record; the signature check gets only values
 *   of the right form and size.
 * Security/quality: Exact key set and signature length. Returns a short
 *   English reason or undefined.
 */
export function deviceSignatureProblem(value: unknown): string | undefined {
  const keys = keysOf(value);
  if (keys === undefined) return 'not an object';
  const v = value as Record<string, unknown>;
  if (keys.some((k) => !['schema', 'schemaVersion', 'deviceId', 'alg', 'lineSha256', 'signature'].includes(k))) return 'unknown field';
  if (v.schema !== DEVICE_SIGNATURE_SCHEMA || v.schemaVersion !== 1) return 'wrong schema';
  if (!isDeviceId(v.deviceId)) return 'bad device identifier';
  if (v.alg !== DEVICE_ALG) return 'unknown signature method';
  if (typeof v.lineSha256 !== 'string' || !HEX64.test(v.lineSha256)) return 'bad line hash';
  if (typeof v.signature !== 'string' || !B64.test(v.signature) || Math.floor((v.signature.length * 3) / 4) - (v.signature.match(/=/gu)?.length ?? 0) !== DEVICE_SIGNATURE_BYTES) return 'bad signature';
  return undefined;
}

/**
 * What: Checks the device entry of a "device-added" event.
 * Why: Shared by the case log writer and checker.
 * Security/quality: Exact key set, at least one known kind, no duplicates,
 *   label as clean short text (the caller cleans it). Returns a reason or
 *   undefined.
 */
export function deviceEntryProblem(value: unknown): string | undefined {
  const keys = keysOf(value);
  if (keys === undefined) return 'a device entry must be an object';
  const v = value as Record<string, unknown>;
  if (keys.some((k) => !['deviceId', 'alg', 'publicKey', 'kinds', 'label'].includes(k))) return 'unknown field in the device entry';
  if (!isDeviceId(v.deviceId)) return 'bad device identifier';
  if (v.alg !== DEVICE_ALG || typeof v.publicKey !== 'string' || !B64_32.test(v.publicKey)) return 'bad device key';
  const kinds = v.kinds;
  if (!Array.isArray(kinds) || kinds.length === 0 || kinds.length > DEVICE_KINDS.length || new Set(kinds).size !== kinds.length || kinds.some((k) => !(DEVICE_KINDS as readonly unknown[]).includes(k))) return 'bad device kinds';
  if (v.label !== undefined && (typeof v.label !== 'string' || v.label === '' || v.label.length > 80)) return 'bad device label';
  return undefined;
}

/** The part of a case event the register needs. */
export interface RegisterEvent {
  readonly seq: number;
  readonly at: string;
  readonly action: string;
  readonly target?: string;
  readonly registeredDevice?: RegisteredDeviceEntry;
  readonly revokedDevice?: string;
  readonly reason?: string;
}

/**
 * What: Rebuilds the device register from the events of a case log.
 * Why: The log is the only source; nothing outside it can add a device.
 * Security/quality: A device added twice, a key used by two devices, or a
 *   revocation of an unknown or already revoked device is an error, so a
 *   hand-made line cannot quietly replace a key or move a revocation.
 */
export function deviceRegister(events: readonly RegisterEvent[]): { readonly devices: ReadonlyMap<string, RegisteredDevice>; readonly problem?: string } {
  const devices = new Map<string, RegisteredDevice>();
  for (const e of events) {
    if (e.action === 'device-added') {
      const d = e.registeredDevice;
      if (d === undefined) return { devices, problem: `line ${e.seq}: a device registration needs the device` };
      if (devices.has(d.deviceId)) return { devices, problem: `line ${e.seq}: the device is already registered` };
      if ([...devices.values()].some((x) => x.publicKey === d.publicKey)) return { devices, problem: `line ${e.seq}: the key belongs to another device` };
      devices.set(d.deviceId, { ...d, ...(e.target === undefined ? {} : { person: e.target }), addedSeq: e.seq, addedAt: e.at });
    } else if (e.action === 'device-revoked') {
      const id = e.revokedDevice;
      const known = id === undefined ? undefined : devices.get(id);
      if (id === undefined || known === undefined) return { devices, problem: `line ${e.seq}: the revoked device is not registered` };
      if (known.revoked !== undefined) return { devices, problem: `line ${e.seq}: the device is already revoked` };
      devices.set(id, { ...known, revoked: { seq: e.seq, at: e.at, reason: e.reason as RevokeReason } });
    }
  }
  return { devices };
}

/** How a line signed by a device stands against the register. */
export type DeviceStanding =
  /** In the register and not revoked. */
  | 'registered'
  /** Not in the register (a hint: devices may be registered later). */
  | 'unregistered'
  /** Revoked, but the line's time-stamp is earlier: still valid. */
  | 'before-revocation'
  /** Revoked, and the line's time-stamp is not earlier: refused. */
  | 'after-revocation'
  /** Revoked, and the line has no valid time-stamp to show it was earlier. */
  | 'unproven';

/**
 * What: Decides how a signed line stands, given the device's register
 *   entry, the time of the line's valid RFC 3161 time-stamp, and the
 *   moment the revocation counts from.
 * Why: A revoked device's earlier work stays valid only if a third party
 *   (the time-stamp authority) confirms it came first; the line's own time
 *   is what the device claims and could be backdated after a theft.
 * Security/quality: Compares instants, not strings; an unreadable time
 *   counts as no proof. The caller gives the cut-off: the time-stamp of the
 *   revocation line where it has one, otherwise its stated time (the key
 *   holders' claim). Lines of the case log itself are decided by their
 *   order instead (see the case check), not here.
 */
export function deviceStanding(device: RegisteredDevice | undefined, stampTime: string | undefined, cutoff?: string): DeviceStanding {
  if (device === undefined) return 'unregistered';
  if (device.revoked === undefined) return 'registered';
  const revokedAt = Date.parse(cutoff ?? device.revoked.at);
  const stamped = stampTime === undefined ? Number.NaN : Date.parse(stampTime);
  if (Number.isNaN(stamped) || Number.isNaN(revokedAt)) return 'unproven';
  return stamped < revokedAt ? 'before-revocation' : 'after-revocation';
}
