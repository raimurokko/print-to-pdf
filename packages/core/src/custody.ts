/**
 * What: The chain of custody of a capture: one JSON line per event
 *   (captured, validated, handed over …) in "<id>_custody.jsonl" next to
 *   the capture folder. Each line carries the SHA-256 of the line before it
 *   and of itself, so any change, insertion or deletion breaks the chain.
 * Why: Courts and the Berkeley Protocol ask who had a capture, when, and
 *   whether it stayed unchanged. The capture folder itself must never
 *   change, so the chain lives beside it; its first line ("captured") names
 *   the SHA-256 of manifest.json, which the time-stamp covers, and so
 *   anchors the chain in time.
 * Security/quality: Free text (actor, target, note) is cleaned of control
 *   and bidi characters and capped. No user or computer names are ever
 *   added automatically. Lines are written as canonical JSON (fixed key
 *   order), so the hashes can be recomputed by anyone. Pure functions; the
 *   caller appends the line to the file.
 */
import { sha256Hex } from './evidence.ts';
import { cleanText } from './text.ts';

export const CUSTODY_SCHEMA = 'print-to-pdf/custody-event';
export const CUSTODY_SCHEMA_VERSION = 1;

/** Things that can happen to a capture after it was made. */
export const CUSTODY_ACTIONS = ['captured', 'validated', 'exported', 'handed-over', 'received', 'copied', 'redacted-copy', 'deleted', 'note'] as const;
export type CustodyAction = (typeof CUSTODY_ACTIONS)[number];

/**
 * The part the actor played in an event, in the words used by the CASE
 * ontology for investigations: "investigator" collects, "examiner" checks
 * or analyses, "custodian" keeps, "recipient" receives. Optional; it makes
 * an export to CASE (performer of an investigative action) unambiguous.
 */
export const PERFORMER_ROLES = ['investigator', 'examiner', 'custodian', 'recipient'] as const;
export type PerformerRole = (typeof PERFORMER_ROLES)[number];

/**
 * What: Checks a performer role, if one is given.
 * Why: The role is copied into exports; an unknown word would break the
 *   mapping there.
 * Security/quality: Only the four fixed words pass; anything else throws,
 *   so a misspelt role is never written into a hashed line.
 */
export function checkPerformerRole(role: string | undefined): PerformerRole | undefined {
  if (role === undefined) return undefined;
  if (!(PERFORMER_ROLES as readonly string[]).includes(role)) throw new TypeError('Unknown performer role');
  return role as PerformerRole;
}

/** One event as written to the file. */
export interface CustodyEvent {
  readonly schema: typeof CUSTODY_SCHEMA;
  readonly schemaVersion: typeof CUSTODY_SCHEMA_VERSION;
  readonly seq: number;
  readonly at: string;
  readonly captureId: string;
  readonly action: CustodyAction;
  /** Pseudonym or free name, only if given. */
  readonly actor?: string;
  /** Part the actor played (see PERFORMER_ROLES), only if given. */
  readonly performerRole?: PerformerRole;
  /** Recipient, place or system, only if given. */
  readonly target?: string;
  readonly note?: string;
  /** SHA-256 of manifest.json at the time of the event. */
  readonly manifestSha256: string;
  /** SHA-256 of manifest.tsr, if there is one. */
  readonly timestampSha256?: string;
  /** Result, e.g. of a check ("ok", "changed"). */
  readonly result?: string;
  /** SHA-256 of the previous line as written, or null for the first. */
  readonly prev: string | null;
  /** SHA-256 of this line without this field. */
  readonly sha256: string;
}

/** The parts the caller provides. */
export interface CustodyInput {
  readonly at: string;
  readonly captureId: string;
  readonly action: CustodyAction;
  readonly actor?: string;
  readonly performerRole?: PerformerRole;
  readonly target?: string;
  readonly note?: string;
  readonly manifestSha256: string;
  readonly timestampSha256?: string;
  readonly result?: string;
}

const MAX_TEXT = 200;
const HEX64 = /^[0-9a-f]{64}$/u;

/** Cleans and caps a free text; empty means absent. */
function free(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const clean = cleanText(value).slice(0, MAX_TEXT);
  return clean === '' ? undefined : clean;
}

/** The event without `sha256`, in fixed key order. */
function body(seq: number, input: CustodyInput, prev: string | null): Omit<CustodyEvent, 'sha256'> {
  const actor = free(input.actor);
  const target = free(input.target);
  const note = free(input.note);
  const result = free(input.result);
  return {
    schema: CUSTODY_SCHEMA,
    schemaVersion: CUSTODY_SCHEMA_VERSION,
    seq,
    at: input.at,
    captureId: input.captureId,
    action: input.action,
    ...(actor === undefined ? {} : { actor }),
    ...(input.performerRole === undefined ? {} : { performerRole: input.performerRole }),
    ...(target === undefined ? {} : { target }),
    ...(note === undefined ? {} : { note }),
    manifestSha256: input.manifestSha256,
    ...(input.timestampSha256 === undefined ? {} : { timestampSha256: input.timestampSha256 }),
    ...(result === undefined ? {} : { result }),
    prev,
  };
}

/**
 * What: Builds the next line of a chain.
 * Why: One place computes sequence, link and hash.
 * Security/quality: The previous line is taken exactly as written (without
 *   its line break); hashes are lower-case hex SHA-256.
 */
export async function nextCustodyLine(previousLine: string | undefined, input: CustodyInput): Promise<string> {
  if (!CUSTODY_ACTIONS.includes(input.action)) throw new TypeError('Unknown custody action');
  checkPerformerRole(input.performerRole);
  if (!HEX64.test(input.manifestSha256) || (input.timestampSha256 !== undefined && !HEX64.test(input.timestampSha256))) throw new TypeError('Bad hash');
  let seq = 1;
  let prev: string | null = null;
  if (previousLine !== undefined) {
    const last = JSON.parse(previousLine) as { seq?: unknown };
    if (typeof last.seq !== 'number') throw new TypeError('The previous line is not a custody event');
    seq = last.seq + 1;
    prev = await sha256Hex(new TextEncoder().encode(previousLine));
  }
  const unsigned = body(seq, input, prev);
  const sha256 = await sha256Hex(new TextEncoder().encode(JSON.stringify(unsigned)));
  return JSON.stringify({ ...unsigned, sha256 });
}

/** Result of checking a chain. */
export interface CustodyCheck {
  readonly ok: boolean;
  readonly events: readonly CustodyEvent[];
  /** First problem found, with the line number. */
  readonly problem?: string;
}

/**
 * What: Checks a whole chain file.
 * Why: Used by "validate" and by anyone who wants to repeat the check.
 * Security/quality: Every line must parse, have the next sequence number,
 *   link to the line before it, carry a correct own hash, belong to the
 *   same capture, and the first line must be "captured" with prev null.
 *   If `manifestSha256` is given, the first line must name it.
 */
export async function checkCustody(text: string, expected: { readonly captureId?: string; readonly manifestSha256?: string } = {}): Promise<CustodyCheck> {
  const lines = text.split('\n').filter((l) => l !== '');
  const events: CustodyEvent[] = [];
  let previous: string | undefined;
  for (const [index, line] of lines.entries()) {
    const n = index + 1;
    let event: CustodyEvent;
    try {
      event = JSON.parse(line) as CustodyEvent;
    } catch {
      return { ok: false, events, problem: `line ${n}: not JSON` };
    }
    const { sha256, ...rest } = event;
    const own = await sha256Hex(new TextEncoder().encode(JSON.stringify(rest)));
    if (own !== sha256) return { ok: false, events, problem: `line ${n}: changed (own hash does not match)` };
    if (event.schema !== CUSTODY_SCHEMA || event.seq !== n) return { ok: false, events, problem: `line ${n}: wrong sequence or format` };
    const link = previous === undefined ? null : await sha256Hex(new TextEncoder().encode(previous));
    if (event.prev !== link) return { ok: false, events, problem: `line ${n}: link to the previous line is broken (line removed, inserted or changed)` };
    if (n === 1 && event.action !== 'captured') return { ok: false, events, problem: 'line 1: the chain must start with "captured"' };
    if (expected.captureId !== undefined && event.captureId !== expected.captureId) return { ok: false, events, problem: `line ${n}: belongs to another capture` };
    if (n === 1 && expected.manifestSha256 !== undefined && event.manifestSha256 !== expected.manifestSha256) return { ok: false, events, problem: 'line 1: names another manifest' };
    events.push(event);
    previous = line;
  }
  if (events.length === 0) return { ok: false, events, problem: 'empty chain' };
  return { ok: true, events };
}

/** File name of the chain next to a capture folder or ZIP. */
export function custodyFileName(id: string): string {
  return `${id}_custody.jsonl`;
}

/**
 * What: Folder and file name of the RFC 3161 time-stamp of one event:
 *   "<id>_custody/<seq>.tsr" next to the chain.
 * Why: Each line is time-stamped on its own (over the SHA-256 of the line
 *   as written, without line break). A line can then not be rewritten
 *   later with an earlier time, and the order of events is fixed by an
 *   independent authority.
 * Security/quality: The sequence number is checked to be a positive
 *   integer, so the name can never leave its folder.
 */
export function custodyStampFolder(id: string): string {
  return `${id}_custody`;
}
export function custodyStampName(seq: number): string {
  if (!Number.isInteger(seq) || seq < 1) throw new TypeError('Bad sequence number');
  return `${seq}.tsr`;
}
