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
  /** Place or system in words, only if given. */
  readonly location?: string;
  /** SHA-256 of what went into a derived step (export, copy, redaction). */
  readonly inputSha256?: string;
  /** SHA-256 of what came out of it. */
  readonly resultSha256?: string;
  /** Identifier of the result if it is a capture of its own. */
  readonly resultCaptureId?: string;
  /** For "received": the "handed-over" line this receipt answers. */
  readonly answers?: LineRef;
  /** Device that wrote and signed this line, if it had a device key. */
  readonly device?: string;
  /** SHA-256 of the previous line as written, or null for the first. */
  readonly prev: string | null;
  /** SHA-256 of this line without this field. */
  readonly sha256: string;
}

/** Points at one earlier line by its number and own hash. */
export interface LineRef {
  readonly seq: number;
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
  readonly location?: string;
  readonly inputSha256?: string;
  readonly resultSha256?: string;
  readonly resultCaptureId?: string;
  readonly answers?: LineRef;
  readonly device?: string;
}

const MAX_TEXT = 200;
const HEX64 = /^[0-9a-f]{64}$/u;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;

/**
 * What: Checks a reference to an earlier line.
 * Why: "received" must name exactly one "handed-over" line; a malformed
 *   reference could never be matched and would hide an open hand-over.
 * Security/quality: Positive integer and lower-case hex only; the object
 *   is rebuilt with these two keys, so nothing else is written.
 */
export function checkLineRef(ref: LineRef | undefined): LineRef | undefined {
  if (ref === undefined) return undefined;
  if (!Number.isInteger(ref.seq) || ref.seq < 1 || typeof ref.sha256 !== 'string' || !HEX64.test(ref.sha256)) throw new TypeError('Bad line reference');
  return { seq: ref.seq, sha256: ref.sha256 };
}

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
  const location = free(input.location);
  const answers = checkLineRef(input.answers);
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
    ...(location === undefined ? {} : { location }),
    ...(input.inputSha256 === undefined ? {} : { inputSha256: input.inputSha256 }),
    ...(input.resultSha256 === undefined ? {} : { resultSha256: input.resultSha256 }),
    ...(input.resultCaptureId === undefined ? {} : { resultCaptureId: input.resultCaptureId }),
    ...(answers === undefined ? {} : { answers }),
    ...(input.device === undefined ? {} : { device: input.device }),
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
  for (const h of [input.timestampSha256, input.inputSha256, input.resultSha256]) if (h !== undefined && !HEX64.test(h)) throw new TypeError('Bad hash');
  if (!HEX64.test(input.manifestSha256)) throw new TypeError('Bad hash');
  if (input.resultCaptureId !== undefined && !UUID.test(input.resultCaptureId)) throw new TypeError('Bad capture identifier');
  // A hand-over names its recipient; a receipt names the hand-over it answers.
  if (input.action === 'handed-over' && free(input.target) === undefined) throw new TypeError('A hand-over needs a recipient');
  if (input.action === 'received' && input.answers === undefined) throw new TypeError('A receipt must name the hand-over it answers');
  if (input.action !== 'received' && input.answers !== undefined) throw new TypeError('Only a receipt answers a hand-over');
  if (input.device !== undefined && !UUID.test(input.device)) throw new TypeError('Bad device identifier');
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
  /** Lines of hand-overs that no receipt answers yet. */
  readonly openHandovers?: readonly number[];
  /** Lines of receipts written before receipts had to name their hand-over. */
  readonly unlinkedReceipts?: readonly number[];
}

/**
 * What: Checks the hand-over and receipt pairs of a list of events.
 * Why: A hand-over without a receipt is an open transfer; a receipt that
 *   names a line that is not a hand-over, or a hand-over answered twice,
 *   would let a chain claim a transfer that never happened. Shared by the
 *   chain of a capture and the log of a case.
 * Security/quality: The named line must come earlier, be a "handed-over"
 *   line and carry exactly the named own hash. Receipts from before this
 *   rule (no reference) are counted, not refused, so old chains stay valid.
 */
export function checkPairs(events: readonly { readonly seq: number; readonly action: string; readonly sha256: string; readonly answers?: LineRef }[]): { readonly problem?: string; readonly open: number[]; readonly unlinked: number[] } {
  const answered = new Set<number>();
  const unlinked: number[] = [];
  for (const e of events) {
    if (e.answers !== undefined && e.action !== 'received') return { problem: `line ${e.seq}: only a receipt answers a hand-over`, open: [], unlinked };
    if (e.action !== 'received') continue;
    if (e.answers === undefined) {
      unlinked.push(e.seq);
      continue;
    }
    const target = events.find((x) => x.seq === e.answers?.seq);
    if (target === undefined || target.seq >= e.seq || target.action !== 'handed-over' || target.sha256 !== e.answers.sha256) return { problem: `line ${e.seq}: the receipt does not answer an earlier hand-over`, open: [], unlinked };
    if (answered.has(target.seq)) return { problem: `line ${e.seq}: hand-over ${target.seq} was already received`, open: [], unlinked };
    answered.add(target.seq);
  }
  const open = events.filter((e) => e.action === 'handed-over' && !answered.has(e.seq)).map((e) => e.seq);
  return { open, unlinked };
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
    if (event.schema !== CUSTODY_SCHEMA || event.schemaVersion !== CUSTODY_SCHEMA_VERSION || event.seq !== n) return { ok: false, events, problem: `line ${n}: wrong sequence or format` };
    const shape = custodyShapeProblem(event as unknown as Record<string, unknown>);
    if (shape !== undefined) return { ok: false, events, problem: `line ${n}: ${shape}` };
    const link = previous === undefined ? null : await sha256Hex(new TextEncoder().encode(previous));
    if (event.prev !== link) return { ok: false, events, problem: `line ${n}: link to the previous line is broken (line removed, inserted or changed)` };
    if (n === 1 && event.action !== 'captured') return { ok: false, events, problem: 'line 1: the chain must start with "captured"' };
    if (expected.captureId !== undefined && event.captureId !== expected.captureId) return { ok: false, events, problem: `line ${n}: belongs to another capture` };
    if (n === 1 && expected.manifestSha256 !== undefined && event.manifestSha256 !== expected.manifestSha256) return { ok: false, events, problem: 'line 1: names another manifest' };
    events.push(event);
    previous = line;
  }
  if (events.length === 0) return { ok: false, events, problem: 'empty chain' };
  const pairs = checkPairs(events);
  if (pairs.problem !== undefined) return { ok: false, events, problem: pairs.problem };
  return { ok: true, events, openHandovers: pairs.open, unlinkedReceipts: pairs.unlinked };
}

/** Keys a chain line may have, in the order they are written. */
const CUSTODY_KEYS = ['schema', 'schemaVersion', 'seq', 'at', 'captureId', 'action', 'actor', 'performerRole', 'target', 'note', 'manifestSha256', 'timestampSha256', 'result', 'location', 'inputSha256', 'resultSha256', 'resultCaptureId', 'answers', 'device', 'prev', 'sha256'] as const;

/**
 * What: Checks the form of one parsed chain line: only known keys, a known
 *   action, free texts as clean strings, hashes and identifiers in form.
 * Why: The own hash only proves that a line was not changed after it was
 *   hashed; whoever writes a line can hash anything. Without this check a
 *   hand-made line could carry unknown keys, an object as note, or control
 *   characters that later reach the terminal (list, messages).
 * Security/quality: Free texts must be strings that the writer's cleaning
 *   would leave as they are (no control or bidi characters, within the
 *   length), so what is shown is what was hashed. Returns a short English
 *   reason or undefined. A hand-over without recipient is not refused here:
 *   older versions allowed it.
 */
export function custodyShapeProblem(event: Record<string, unknown>): string | undefined {
  for (const key of Object.keys(event)) if (!(CUSTODY_KEYS as readonly string[]).includes(key)) return `unknown field ${key}`;
  if (typeof event.action !== 'string' || !(CUSTODY_ACTIONS as readonly string[]).includes(event.action)) return 'unknown action';
  if (typeof event.at !== 'string' || Number.isNaN(Date.parse(event.at))) return 'bad time';
  if (typeof event.captureId !== 'string' || !UUID.test(event.captureId)) return 'bad capture identifier';
  for (const key of ['actor', 'target', 'note', 'result', 'location'] as const) {
    const v = event[key];
    if (v !== undefined && (typeof v !== 'string' || free(v) !== v)) return `bad text in ${key}`;
  }
  for (const key of ['manifestSha256', 'timestampSha256', 'inputSha256', 'resultSha256'] as const) {
    const v = event[key];
    if ((v !== undefined || key === 'manifestSha256') && (typeof v !== 'string' || !HEX64.test(v))) return `bad hash in ${key}`;
  }
  if (event.resultCaptureId !== undefined && (typeof event.resultCaptureId !== 'string' || !UUID.test(event.resultCaptureId))) return 'bad result identifier';
  if (event.device !== undefined && (typeof event.device !== 'string' || !UUID.test(event.device))) return 'bad device identifier';
  try {
    checkPerformerRole(event.performerRole as string | undefined);
    checkLineRef(event.answers as LineRef | undefined);
  } catch {
    return 'bad role or line reference';
  }
  if (event.answers !== undefined && Object.keys(event.answers as object).some((k) => k !== 'seq' && k !== 'sha256')) return 'bad line reference';
  return undefined;
}

/** File name of the chain next to a capture folder or ZIP. */
export function custodyFileName(id: string): string {
  return `${id}_custody.jsonl`;
}

/**
 * What: Folder and file name of the RFC 3161 time-stamp of one event:
 *   "<id>_custody/<seq>.tsr" next to the chain; further stamps from other
 *   authorities (--timestamp-all) as "<seq>.2.tsr" up to "<seq>.9.tsr".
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
export function custodyStampName(seq: number, n = 1): string {
  if (!Number.isInteger(seq) || seq < 1) throw new TypeError('Bad sequence number');
  if (!Number.isInteger(n) || n < 1 || n > MAX_EVENT_STAMPS) throw new TypeError('Bad stamp number');
  return n === 1 ? `${seq}.tsr` : `${seq}.${n}.tsr`;
}

/**
 * What: Name of a stamp added later for an event that had none
 *   ("<seq>.late.tsr").
 * Why: A stamp made after later events were stamped would break the rule
 *   that stamp times follow the order of events; kept apart, it still shows
 *   that the line existed by then, without upsetting the order check.
 * Security/quality: Numbers only, like custodyStampName.
 */
export function custodyLateStampName(seq: number): string {
  if (!Number.isInteger(seq) || seq < 1) throw new TypeError('Bad sequence number');
  return `${seq}.late.tsr`;
}

/**
 * Most stamps per event: the main one ("<seq>.tsr") and further ones from
 * other authorities ("<seq>.2.tsr" …), as for the manifest. Kept small so
 * a check never reads an unbounded number of files.
 */
export const MAX_EVENT_STAMPS = 9;
