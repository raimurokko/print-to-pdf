/**
 * Case commands for both kinds of unencrypted case on disk.
 *
 * What: Picks the implementation by the case's storage: cases stored in
 *   OCFL 1.1 (every case made from now on) or the older folder layout
 *   (case-log.jsonl next to the capture folders).
 * Why: New cases are stored in OCFL; older ones stay readable and
 *   checkable, and move with "case migrate". Writing into an older case is
 *   refused, so no case is ever half in one layout and half in the other.
 * Security/quality: The choice comes from case.json only; nothing here
 *   relaxes a check of either implementation.
 */

import { stat } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { CASE_FILE, CASE_STAMP_FOLDER, type CaseEvent, type CaseMember, type CaseProof, type LineRef } from '@print-to-pdf/core';
import { CaseError, checkCase, type GuardResult, guardPlainCase, plainPinId, proveInCase, readCase, recordChainHead, type CaseCheck } from './case.ts';
import { continuesPin, countingPin, fingerprintOf, normaliseFingerprint, readPin, type Pin } from './casesign.ts';
import { CaseStore, isOcflCase } from './casestore.ts';
import type { LineStamper } from './custody.ts';
import { checkOcflCase, guardOcflCase, ocflRecordChainHead, proveOcfl, readOcflCase } from './ocflcase.ts';
import { hasSigningField, plainSigningOf } from './plainsign.ts';
import { refuseNotReal } from './caseentries.ts';
import { readPlainFile, readPlainText } from './plainfile.ts';
import type { TrustedLists } from './trustedlist.ts';

/** What every reader of a case needs, whatever its storage. */
export interface AnyCaseState {
  readonly caseId: string;
  readonly title?: string;
  readonly createdAt: string;
  readonly lines: readonly string[];
  /** Whether case log line `seq` has its main time-stamp. */
  readonly logStamped: (seq: number) => Promise<boolean>;
  readonly members: readonly CaseMember[];
  readonly events: readonly CaseEvent[];
  /** Set for cases stored in OCFL (members are read through it). */
  readonly store?: CaseStore;
}

/**
 * What: Reads a case of either kind.
 * Why: Search, report and selectors only read.
 * Security/quality: Both readers check the log first. A log without any
 *   event is read in both layouts, so a report can still say that it is
 *   missing. Only the report asks for a case with links in it, too
 *   ("evenNotReal"), and names them.
 */
export async function readAnyCase(dir: string, options: { readonly evenNotReal?: boolean } = {}): Promise<AnyCaseState> {
  if (await isOcflCase(dir)) {
    const s = await readOcflCase(dir, options);
    const createdAt = (JSON.parse(new TextDecoder().decode(s.caseJson)) as { createdAt?: unknown }).createdAt;
    return { caseId: s.store.info.caseId, ...(s.title === undefined ? {} : { title: s.title }), createdAt: typeof createdAt === 'string' ? createdAt : '', lines: s.lines, members: s.members, events: s.events, store: s.store, logStamped: (seq) => Promise.resolve(s.logNames.includes(`stamps/${seq}.tsr`)) };
  }
  const s = await readCase(dir, { emptyLog: true, ...options });
  return { caseId: s.info.caseId, ...(s.info.title === undefined ? {} : { title: s.info.title }), createdAt: s.info.createdAt, lines: s.lines, members: s.members, events: s.events, logStamped: (seq) => stat(join(dir, CASE_STAMP_FOLDER, `${seq}.tsr`)).then(() => true, () => false) };
}

/**
 * What: Refuses to write into a case in the older folder layout, or into
 *   an encrypted case by the steps of unencrypted ones.
 * Why: Older cases are moved first ("case migrate"), never extended; an
 *   encrypted case has its own steps (and is never pointed to migrate).
 * Security/quality: A folder that is no case at all gives the usual
 *   "not a case" reason; an encrypted case is recognised by its seal.
 */
export async function requireOcflCase(dir: string): Promise<void> {
  await refuseNotReal(dir);
  if (await isOcflCase(dir)) return;
  if (await stat(join(dir, 'seal.jsonl')).then((s) => s.isFile(), () => false)) throw new CaseError('encrypted', dir);
  const known = await readPlainText(join(dir, CASE_FILE)).then(() => true, () => false);
  throw new CaseError(known ? 'legacy' : 'not-a-case', dir);
}

/**
 * What: The older-layout case a capture folder lies in, if any; for a
 *   capture in an encrypted case it refuses with "encrypted".
 * Why: Steps on a capture (such as adding missing stamps) must not extend
 *   an older case either (it is moved first), and an encrypted case has its
 *   own steps, so it is never pointed to "migrate".
 * Security/quality: Looks only at the folder above the capture; an
 *   encrypted case is recognised by its seal.
 */
export async function legacyCaseAround(capture: string): Promise<string | undefined> {
  const parent = dirname(capture);
  await refuseNotReal(parent);
  if (!(await stat(join(parent, CASE_FILE)).then((s) => s.isFile(), () => false))) return undefined;
  if (await isOcflCase(parent)) return undefined;
  // An encrypted case is never sent to "migrate"; it has its own steps.
  if (await stat(join(parent, 'seal.jsonl')).then((s) => s.isFile(), () => false)) throw new CaseError('encrypted', parent);
  return parent;
}

/**
 * What: "case check" for either kind of case.
 * Why: Older cases stay checkable.
 * Security/quality: Each layout's own full check.
 */
export async function checkAnyCase(dir: string, lists?: TrustedLists, expectedFingerprint?: string): Promise<CaseCheck> {
  return (await isOcflCase(dir)) ? checkOcflCase(dir, lists, expectedFingerprint) : checkCase(dir, lists, expectedFingerprint);
}

/**
 * What the comparison with this device's remembered state gave: the case
 * continues it; no state is remembered; the log was rolled back or
 * replaced; another fingerprint is remembered; the case has no signing key
 * although this device knows it as signed; the pin store cannot be read.
 */
export type PinComparison = 'continues' | 'none' | 'rolled-back' | 'other-fingerprint' | 'no-key' | 'unreadable';

/**
 * What: Compares an unencrypted case with the state this device remembers;
 *   nothing if there is no key and no remembered state.
 * Why: "case check" on the device that wrote a revocation must not call a
 *   version from before it whole and unchanged; its own signatures are
 *   genuine, so only the remembered state shows it.
 * Security/quality:
 *   - Reads only: a check never stores or moves a pin, so checking a
 *     changed case cannot make it the remembered one.
 *   - A pin store that is damaged, or an entry of the wrong form, gives
 *     "unreadable", never "continues" or a false roll-back.
 *   - The caller decides what is an error; "no-key" also fits an honest
 *     working copy made with "case open".
 */
export async function comparePin(dir: string, options: { readonly expectedFingerprint?: string; readonly replacePin?: boolean; readonly env: NodeJS.ProcessEnv }): Promise<PinComparison | undefined> {
  const { caseId, lines } = await readAnyCase(dir, { evenNotReal: true });
  const caseJson = await readPlainFile(join(dir, CASE_FILE));
  const signing = plainSigningOf(caseJson);
  // A signing field of the wrong form is an error of the check already.
  if (signing === undefined && hasSigningField(caseJson)) return undefined;
  let stored: Pin | undefined;
  try {
    stored = (await readPin(plainPinId(caseId), [], options.env)).pin;
    if (stored !== undefined && (typeof stored.fingerprint !== 'string' || !Number.isSafeInteger(stored.seq) || stored.seq < 1 || typeof stored.lineSha256 !== 'string')) return 'unreadable';
  } catch {
    return 'unreadable';
  }
  if (signing === undefined) return stored === undefined ? undefined : 'no-key';
  const pin = countingPin(stored, options.expectedFingerprint === undefined ? undefined : normaliseFingerprint(options.expectedFingerprint), options.replacePin);
  if (pin === undefined) return 'none';
  if (pin.fingerprint !== fingerprintOf(caseId, signing)) return 'other-fingerprint';
  return continuesPin(pin, lines) ? 'continues' : 'rolled-back';
}

/**
 * What: "case prove" for either kind of case.
 * Why: Proofs of older cases stay possible.
 * Security/quality: The member list comes from the checked log.
 */
export async function proveAnyCase(dir: string, which: string, seq?: number): Promise<CaseProof> {
  return (await isOcflCase(dir)) ? proveOcfl(dir, which, seq) : proveInCase(dir, which, seq);
}

/**
 * What: The check before this device writes into a case.
 * Why: Only cases stored in OCFL take writes.
 * Security/quality: Refuses older cases first, then the full guard.
 */
export async function guardAnyCase(dir: string, options: Parameters<typeof guardOcflCase>[1]): Promise<GuardResult> {
  await requireOcflCase(dir);
  return (await isOcflCase(dir)) ? guardOcflCase(dir, options) : guardPlainCase(dir, options);
}

/**
 * What: Records a member's new chain head in the case log.
 * Why: Called after a custody event on a capture inside a case.
 * Security/quality: Each layout's own writer (older cases are refused
 *   earlier by the guard).
 */
export async function recordAnyChainHead(dir: string, captureId: string, head: LineRef, now: Date, stamp?: LineStamper): Promise<{ seq: number; stampedAt?: Date; stampFailed?: true } | undefined> {
  return (await isOcflCase(dir)) ? ocflRecordChainHead(dir, captureId, head, now, stamp) : recordChainHead(dir, captureId, head, now, stamp);
}

/**
 * What: Tells whether a folder is an unencrypted case of either kind.
 * Why: Custody on a capture inside a case also updates the case.
 * Security/quality: Reads case.json and the log; any problem means "no".
 */
export async function isAnyPlainCase(dir: string): Promise<boolean> {
  if (await isOcflCase(dir)) return true;
  return readCase(dir).then(() => true, () => false);
}
