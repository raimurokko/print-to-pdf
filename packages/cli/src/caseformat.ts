/**
 * What: File names, types and small helpers shared by every part of the
 *   encrypted case code: seal lines, key folders, the error type, hashes.
 * Why: One place for the layout of an encrypted case, so every command
 *   reads and writes it the same way.
 * Security/quality: No input/output and no secrets here; names that decide
 *   what counts as a key file or a journal live only in this module.
 */

import { createHash, randomBytes } from 'node:crypto';
import { SELECTORS_FILE } from '@print-to-pdf/core';
import { type PublicRecipient } from './casekeys.ts';
import type { LeftOver } from './caseplace.ts';

/** Names inside an encrypted case. */
export const SEAL_FILE = 'seal.jsonl';
export const SEAL_STAMPS = 'seal-stamps';
export const LOG_AGE = 'log.age';
/** Content type of the case's own key since signatures exist. */
export const OWN_KEY_SCHEMA = 'print-to-pdf/case-own-key';
/** The case's secret signing key, encrypted like the case. */
export const SIGNING_AGE = 'casekey/signing.age';
export const INFO_AGE = 'info.age';
export const LOG_DIR = 'log';
export const PASS_AGE = 'passphrase.age';
export const ITEMS = 'items';
export const SHARES = 'shares';
export const KEYS = 'keys';
export const RECIPIENTS = 'recipients';
export const CASEKEY_PASS = 'casekey/passphrase.age';
export const CASE_RECIPIENT = 'casekey/case-recipient.age';
/**
 * Selector list of the plain case (terms and identifiers the search and the
 * case report mark) and its encrypted form. It reveals what an
 * investigation looks for, so it travels encrypted with the case.
 */
export const SELECTORS_PLAIN = SELECTORS_FILE;
export const SELECTORS_AGE = 'selectors.age';
/**
 * Device signatures of the case log lines (".dsig" files and the device
 * records next to them), carried as one encrypted ZIP. They name which
 * device wrote each line, so they travel locked like the log itself.
 */
export const LOG_SIGNATURES_AGE = 'log-signatures.age';
/** Format name of the first encrypted cases (only version 0.18.0 wrote it): no recipient files, no signature. */
export const FORMAT_V1 = 'age-encryption.org/v1';
/** Format name of encrypted cases with symmetric data and key envelopes. */
export const FORMAT_V2 = 'print-to-pdf/case-v2';

/** Smallest passphrase length accepted (a floor only; the guide advises six or more random words). */
export const MIN_PASSPHRASE = 20;

/** Why an encryption step failed; messages name files or kinds, never secrets. */
export class CryptError extends Error {
  readonly reason: 'bad-recipient' | 'weak-passphrase' | 'no-key' | 'wrong-key' | 'bad-share' | 'not-encrypted' | 'exists' | 'broken' | 'age-program' | 'destroyed' | 'not-confirmed' | 'old-format' | 'needs-shares' | 'work-left' | 'not-anchored' | 'signing-key-swapped' | 'state-changed' | 'signature' | 'pin-store' | 'locked' | 'device-findings' | 'register-unconfirmed' | 'register-working-copy' | 'register-not-anchored' | 'changed-meanwhile' | 'original-changed' | 'shares-inside' | 'shares-folder' | 'target-inside' | 'temp-folder' | 'step-waiting';
  constructor(reason: CryptError['reason'], message: string) {
    super(message);
    this.name = 'CryptError';
    this.reason = reason;
  }
}

/** The line a failed command may have saved already: in the case log, or in the chain of custody of the capture at "capture". */
export interface MaybeSavedEntry {
  readonly part: 'log' | 'custody';
  readonly seq: number;
  readonly action: string;
  readonly capture?: string;
}

/** Why a case operation failed; the message names files, never content. */
export class CaseError extends Error {
  readonly reason: 'not-a-case' | 'exists' | 'broken' | 'bad-capture' | 'not-found' | 'duplicate' | 'no-handover' | 'which-handover' | 'bad-device' | 'confirm-device' | 'legacy' | 'encrypted' | 'incomplete' | 'not-intact' | 'special-file' | 'storage-findings' | 'move-failed' | 'work-changed' | 'foreign-left' | 'unmarked' | 'marker-unknown' | 'key-share' | 'step-damaged' | 'sign-first' | 'moved-already' | 'maybe-saved' | 'not-passed' | 'unreadable' | 'newer-steps' | 'move-encrypted' | 'foreign-entry' | 'not-real' | 'key-share-move';
  /** What a run that failed could not take back (see placeCase). */
  readonly leftOver?: LeftOver;
  /** What may be saved already (reason "maybe-saved"). */
  entry?: MaybeSavedEntry;
  constructor(reason: CaseError['reason'], message: string, leftOver?: LeftOver) {
    super(message);
    this.name = 'CaseError';
    this.reason = reason;
    if (leftOver !== undefined) this.leftOver = leftOver;
  }
}

/** SHA-256 as hex. */
export const sha = (data: Uint8Array | string): string => createHash('sha256').update(data).digest('hex');

/**
 * What: Checks a recipient string and names its kind.
 * Why: Only post-quantum recipients may be used (ML-KEM-768 hybrid, also
 *   on hardware tokens); older X25519 keys are refused, as age advises.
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
  /**
   * For "locked": why the files changed (absent when the case was first
   * locked). "event": a key holder added case log lines (hand-over,
   * receipt, roles, devices, opening, rekeying); such a line is always
   * covered by a signature, never part of the unsigned tail.
   */
  readonly reason?: 'appended' | 'resealed' | 'signing-key' | 'confirmed' | 'event';
  /**
   * For the first "locked" line: number of device findings the case had
   * when it was encrypted (accepted on purpose, or counted by "case
   * rekey"; absent when none).
   */
  readonly deviceFindings?: number;
  /**
   * For the first "locked" line: number of further or later stamps in the
   * chains of custody that did not fit their line when the case was
   * encrypted (absent when none). A warning only, as in a plain case.
   */
  readonly chainInvalid?: number;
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
export function sealLine(body: Omit<SealLine, 'sha256'>): string {
  return JSON.stringify({ ...body, sha256: sha(JSON.stringify(body)) });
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
export interface Share {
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
  /**
   * The case that is encrypted or rekeyed, by the path the user gave.
   * Neither the new case nor the plain shares may lie in it.
   */
  readonly originals?: readonly string[];
  /**
   * Encrypt although the case has device findings (for example lines a
   * stolen device signed after its revocation, which can never be taken
   * out). Their number is then written into the seal, so every check shows
   * it, also without a key.
   */
  readonly acceptDeviceFindings?: boolean;
  /**
   * The fingerprint the user got another way, and whether it replaces the
   * one this device remembers: anchors the signing key of a case in the
   * folder layout whose device register is to go along.
   */
  readonly caseFingerprint?: string;
  readonly replacePin?: boolean;
}

/** One share of the case key. */
export interface CaseKeyShare {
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
export const envelopeName = (name: string): string => `${KEYS}/${name.replace(/\//gu, '__')}.json`;

/** A capture added without a key that a key holder confirms. */
export interface ConfirmedCapture {
  readonly captureId: string;
  readonly at: string;
  /** Whether a time-stamp file for its event is there. */
  readonly stamped: boolean;
}

/** Key folders: everything that can turn ciphertext back into data. */
export const KEY_FOLDERS = [KEYS, 'casekey', SHARES] as const;

/**
 * What: Tells whether a seal file name lies in a key folder.
 * Why: The destruction line must list all of these and keep none.
 * Security/quality: Plain prefix test on names already checked for "..".
 */
export function isKeyFile(name: string): boolean {
  return KEY_FOLDERS.some((f) => name.startsWith(`${f}/`));
}

/**
 * What: A random value for every line a key holder writes.
 * Why: A signature written before its line (by design) must never fit a
 *   line someone else rebuilds later from public data.
 * Security/quality: 128 bits from the system's random source.
 */
export const nonce = (): string => randomBytes(16).toString('hex');

/** Journal of a key holder's step that replaces files in place. */
export const PENDING_FILE = 'seal.pending.json';

/** What the journal holds. */
export interface Pending {
  readonly schema: 'print-to-pdf/case-pending';
  readonly schemaVersion: 1;
  /** SHA-256 of the seal before the step. */
  readonly baseSha256: string;
  /** The whole seal after the step. */
  readonly sealText: string;
  /** Files staged under temporary names and where they go. */
  readonly moves: ReadonlyArray<{ readonly from: string; readonly to: string; readonly sha256: string }>;
}

/** Name of the lock file of an encrypted case. */
export const LOCK_FILE = '.lock';
/** A lock older than this is left over from a run that ended abruptly. */
export const STALE_LOCK_MS = 15 * 60 * 1000;

/**
 * What: The lines of a seal (or of any line-based text), without empty ones.
 * Why: Every part reads the seal the same way.
 * Security/quality: Pure function; parsing of each line is left to callers.
 */
export function linesOf(text: string): string[] {
  return text.split('\n').filter((l) => l !== '');
}

