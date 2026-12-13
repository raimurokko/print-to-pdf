/**
 * What: Decides how well the "qualified" status of a time-stamp is backed
 *   and writes it as a small JSON file next to the time-stamp
 *   (manifest.tsr.json).
 * Why: For a court it matters who says a time-stamp is qualified: the EU
 *   trusted list (strongest), the authority itself inside the signed token,
 *   or only the user. The record states which, with the list details, so a
 *   third party can repeat the check.
 * Security/quality: The file is made after the time-stamp and is not part
 *   of the stamped manifest (it could not be: it describes the stamp). It
 *   holds no secret and no page content, and can always be made again with
 *   "print-to-pdf validate". The level is only "verified-by-trusted-list"
 *   for an explicit "granted" result.
 */
import { TOOL_NAME, TOOL_VERSION, TIMESTAMP_NAME } from '@print-to-pdf/core';
import type { StampResult } from './timestamp.ts';
import { LOTL_ANCHOR, type ListCheck } from './trustedlist.ts';

/** How well "qualified" is backed, strongest first. */
export type QualifiedLevel = 'verified-by-trusted-list' | 'stated-by-authority' | 'stated-by-user' | 'no';

export const TIMESTAMP_CHECK_SCHEMA = 'print-to-pdf/timestamp-check';
export const TIMESTAMP_CHECK_SCHEMA_VERSION = 1;

/**
 * What: Picks the level from the list result and the two statements.
 * Why: One rule for saving and for later checks.
 * Security/quality: Pure; the trusted list wins only with "granted".
 */
export function qualifiedLevel(list: ListCheck | undefined, authorityStatement: boolean, userStatement: boolean): QualifiedLevel {
  if (list?.outcome === 'granted') return 'verified-by-trusted-list';
  if (authorityStatement) return 'stated-by-authority';
  if (userStatement) return 'stated-by-user';
  return 'no';
}

/** The parts of a stamp the record needs. */
export type StampFacts = Pick<StampResult, 'genTime' | 'serial' | 'root' | 'qualifiedStatement' | 'anchor'> & { readonly authority: string };

/**
 * What: Builds the JSON record of one qualification check.
 * Why: Machine-readable for tools and for a language model, readable for
 *   people.
 * Security/quality: Pure; times in UTC ISO form; the authority is given by
 *   host name only (never with log-in data, which the address cannot hold).
 */
export function qualificationRecord(
  stamp: StampFacts,
  list: ListCheck | undefined,
  userStatement: boolean,
  checkedAt: Date,
): Record<string, unknown> {
  const level = qualifiedLevel(list, stamp.qualifiedStatement, userStatement);
  return {
    schema: TIMESTAMP_CHECK_SCHEMA,
    schemaVersion: TIMESTAMP_CHECK_SCHEMA_VERSION,
    checkedAt: checkedAt.toISOString(),
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    timestamp: {
      file: TIMESTAMP_NAME,
      genTime: stamp.genTime.toISOString(),
      serial: stamp.serial,
      authority: stamp.authority,
      root: stamp.root,
      // The listed certificate the chain ends in, so that others can check
      // the time-stamp with standard tools (openssl ts -verify -CAfile …
      // -partial_chain) without searching the trusted list themselves.
      ...(stamp.anchor === undefined ? {} : { anchorCertificate: stamp.anchor.toString() }),
    },
    qualified: level,
    authorityStatement: stamp.qualifiedStatement,
    userStatement,
    trustedList:
      list === undefined
        ? { checked: false }
        : {
            checked: true,
            outcome: list.outcome,
            anchor: LOTL_ANCHOR,
            ...(list.lotl === undefined ? {} : { lotl: { sequence: list.lotl.sequence, issued: list.lotl.issued, url: list.lotl.url, stale: list.lotl.stale } }),
            ...(list.list === undefined
              ? {}
              : { list: { territory: list.list.territory, sequence: list.list.sequence, issued: list.list.issued, url: list.list.url, signer: list.list.signer, stale: list.list.stale } }),
            ...(list.provider === undefined ? {} : { provider: list.provider }),
            ...(list.service === undefined ? {} : { service: list.service }),
            ...(list.status === undefined ? {} : { status: list.status }),
            ...(list.statusSince === undefined ? {} : { statusSince: list.statusSince }),
            ...(list.problem === undefined ? {} : { problem: list.problem }),
          },
  };
}
