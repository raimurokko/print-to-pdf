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

import { readFile, stat } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { CASE_FILE, CASE_STAMP_FOLDER, type CaseEvent, type CaseMember, type CaseProof, type LineRef } from '@print-to-pdf/core';
import { CaseError, checkCase, guardPlainCase, proveInCase, readCase, recordChainHead, type CaseCheck } from './case.ts';
import { CaseStore, isOcflCase } from './casestore.ts';
import type { LineStamper } from './custody.ts';
import { checkOcflCase, guardOcflCase, ocflRecordChainHead, proveOcfl, readOcflCase } from './ocflcase.ts';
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
 * Security/quality: Both readers check the log first.
 */
export async function readAnyCase(dir: string): Promise<AnyCaseState> {
  if (await isOcflCase(dir)) {
    const s = await readOcflCase(dir);
    const createdAt = (JSON.parse(new TextDecoder().decode(s.caseJson)) as { createdAt?: unknown }).createdAt;
    return { caseId: s.store.info.caseId, ...(s.title === undefined ? {} : { title: s.title }), createdAt: typeof createdAt === 'string' ? createdAt : '', lines: s.lines, members: s.members, events: s.events, store: s.store, logStamped: (seq) => Promise.resolve(s.logNames.includes(`stamps/${seq}.tsr`)) };
  }
  const s = await readCase(dir);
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
  if (await isOcflCase(dir)) return;
  if (await stat(join(dir, 'seal.jsonl')).then((s) => s.isFile(), () => false)) throw new CaseError('encrypted', dir);
  const known = await readFile(join(dir, CASE_FILE), 'utf8').then(() => true, () => false);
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
export async function guardAnyCase(dir: string, options: Parameters<typeof guardOcflCase>[1]): Promise<{ unregistered?: true }> {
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
