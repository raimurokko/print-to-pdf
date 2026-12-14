/**
 * What: The log of a case file: one JSON line per event (opened, added,
 *   removed, note) in "case-log.jsonl". Each line names the line before it,
 *   its own hash, the number of captures in the case and the Merkle root
 *   over all of them after the event. Also builds and checks inclusion
 *   proofs for single captures.
 * Why: A single capture is protected by its manifest and time-stamp, a
 *   collection is not: nobody could show that a case held exactly these
 *   captures at a given time, or notice that one was taken out or slipped
 *   in later. With a stamped root per event this becomes provable, and one
 *   capture can be handed over with a proof that it belonged to the case,
 *   without showing the others.
 * Security/quality: The Merkle tree follows RFC 6962 (as used by
 *   Certificate Transparency): leaf hash SHA-256(0x00 || data), node hash
 *   SHA-256(0x01 || left || right), split at the largest power of two below
 *   n. The prefixes keep leaves and nodes apart. Leaves are sorted by
 *   capture identifier, so the root does not depend on the order of adding.
 *   Lines are canonical JSON (fixed key order) so anyone can recompute every
 *   hash. Free text is cleaned and capped. Pure functions; the caller writes
 *   the files.
 */
import { checkPerformerRole, type PerformerRole } from './custody.ts';
import { sha256Hex } from './evidence.ts';
import { cleanText } from './text.ts';

export const CASE_EVENT_SCHEMA = 'print-to-pdf/case-event';
export const CASE_EVENT_SCHEMA_VERSION = 1;
export const CASE_PROOF_SCHEMA = 'print-to-pdf/case-proof';
export const CASE_PROOF_SCHEMA_VERSION = 1;

/** File names inside a case folder. */
export const CASE_FILE = 'case.json';
export const CASE_LOG_FILE = 'case-log.jsonl';
export const CASE_STAMP_FOLDER = 'case-log';

/** Things that happen to a case. */
export const CASE_ACTIONS = ['opened', 'added', 'removed', 'note'] as const;
export type CaseAction = (typeof CASE_ACTIONS)[number];

/** One capture as a member of the case. */
export interface CaseMember {
  readonly captureId: string;
  readonly manifestSha256: string;
  /** Folder name of the capture inside the case. */
  readonly folder: string;
}

/** One event as written to the log. */
export interface CaseEvent {
  readonly schema: typeof CASE_EVENT_SCHEMA;
  readonly schemaVersion: typeof CASE_EVENT_SCHEMA_VERSION;
  readonly seq: number;
  readonly at: string;
  readonly caseId: string;
  readonly action: CaseAction;
  readonly captureId?: string;
  readonly manifestSha256?: string;
  readonly folder?: string;
  readonly actor?: string;
  /** Part the actor played (see PERFORMER_ROLES), only if given. */
  readonly performerRole?: PerformerRole;
  readonly note?: string;
  /** Number of captures in the case after this event. */
  readonly members: number;
  /** Merkle root (hex) over all captures after this event. */
  readonly root: string;
  readonly prev: string | null;
  readonly sha256: string;
}

/** What the caller gives for a new event. */
export interface CaseInput {
  readonly at: string;
  readonly caseId: string;
  readonly action: CaseAction;
  /** For added and removed. */
  readonly member?: CaseMember;
  readonly actor?: string;
  readonly performerRole?: PerformerRole;
  readonly note?: string;
}

const HEX64 = /^[0-9a-f]{64}$/u;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const MAX_TEXT = 500;
const MAX_MEMBERS = 100_000;

/** SHA-256 of bytes, as bytes. */
async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', new Uint8Array(data)));
}

/** Bytes to lower-case hex. */
function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Lower-case hex to bytes. */
function unhex(text: string): Uint8Array {
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Joins byte arrays. */
function join(...parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/**
 * What: The leaf hash of one capture.
 * Why: The leaf binds the capture's fixed identifier to the hash of its
 *   manifest, which in turn lists every file; the folder name is left out,
 *   as renaming a folder does not change the capture.
 * Security/quality: RFC 6962 leaf prefix 0x00.
 */
export async function caseLeaf(member: Pick<CaseMember, 'captureId' | 'manifestSha256'>): Promise<Uint8Array> {
  return sha256(join(Uint8Array.of(0), new TextEncoder().encode(`${member.captureId} ${member.manifestSha256}`)));
}

/** Largest power of two smaller than n (n > 1). */
function split(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/**
 * What: The Merkle tree hash of a list of leaf hashes (RFC 6962, 2.1).
 * Why: One short value stands for the whole case.
 * Security/quality: Node prefix 0x01; the empty tree is SHA-256 of nothing.
 */
export async function merkleRoot(leaves: readonly Uint8Array[]): Promise<Uint8Array> {
  if (leaves.length === 0) return sha256(new Uint8Array(0));
  if (leaves.length === 1) return leaves[0] as Uint8Array;
  const k = split(leaves.length);
  return sha256(join(Uint8Array.of(1), await merkleRoot(leaves.slice(0, k)), await merkleRoot(leaves.slice(k))));
}

/**
 * What: The audit path for the leaf at `index` (RFC 6962, 2.1.1).
 * Why: Shows that one capture is in the case without the other captures.
 * Security/quality: Returns sibling hashes from the leaf upwards.
 */
export async function inclusionPath(leaves: readonly Uint8Array[], index: number): Promise<Uint8Array[]> {
  if (index < 0 || index >= leaves.length) throw new RangeError('index out of range');
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  return index < k
    ? [...(await inclusionPath(leaves.slice(0, k), index)), await merkleRoot(leaves.slice(k))]
    : [...(await inclusionPath(leaves.slice(k), index - k)), await merkleRoot(leaves.slice(0, k))];
}

/**
 * What: Checks an audit path against a root (RFC 9162, 2.1.3.2).
 * Why: Anyone can check a proof with the leaf, its position, the size of
 *   the tree and the sibling hashes.
 * Security/quality: The algorithm consumes exactly the path; a path of the
 *   wrong length fails.
 */
export async function verifyInclusion(leaf: Uint8Array, index: number, size: number, path: readonly Uint8Array[], root: Uint8Array): Promise<boolean> {
  if (!Number.isInteger(index) || !Number.isInteger(size) || index < 0 || index >= size) return false;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const p of path) {
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      r = await sha256(join(Uint8Array.of(1), p, r));
      if ((fn & 1) === 0) {
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      }
    } else {
      r = await sha256(join(Uint8Array.of(1), r, p));
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && hex(r) === hex(root);
}

/** Members sorted by capture identifier (the order of the leaves). */
export function sortedMembers(members: readonly CaseMember[]): CaseMember[] {
  return [...members].sort((a, b) => (a.captureId < b.captureId ? -1 : a.captureId > b.captureId ? 1 : 0));
}

/** Hex Merkle root over members. */
export async function caseRoot(members: readonly CaseMember[]): Promise<string> {
  return hex(await merkleRoot(await Promise.all(sortedMembers(members).map((m) => caseLeaf(m)))));
}

/** Cleans and caps a free text; empty means absent. */
function free(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const clean = cleanText(value).slice(0, MAX_TEXT);
  return clean === '' ? undefined : clean;
}

/**
 * What: Applies one event to the member list.
 * Why: Used both to write and to check, so both agree.
 * Security/quality: Refuses adding a capture twice and removing one that
 *   is not in the case; checks identifiers and hashes.
 */
function apply(members: readonly CaseMember[], action: CaseAction, member: CaseMember | undefined): CaseMember[] {
  if (action === 'opened' || action === 'note') return [...members];
  if (member === undefined || !UUID.test(member.captureId) || !HEX64.test(member.manifestSha256) || member.folder === '' || /[/\\]/u.test(member.folder)) {
    throw new TypeError('A capture needs its identifier, manifest hash and folder name');
  }
  const present = members.some((m) => m.captureId === member.captureId);
  if (action === 'added') {
    if (present) throw new TypeError('The capture is already in the case');
    if (members.length >= MAX_MEMBERS) throw new RangeError('Too many captures in one case');
    return [...members, member];
  }
  if (!present) throw new TypeError('The capture is not in the case');
  return members.filter((m) => m.captureId !== member.captureId);
}

/** The event without its own hash, in fixed key order. */
function body(seq: number, input: CaseInput, members: number, root: string, prev: string | null): Omit<CaseEvent, 'sha256'> {
  const actor = free(input.actor);
  const note = free(input.note);
  const m = input.member;
  return {
    schema: CASE_EVENT_SCHEMA,
    schemaVersion: CASE_EVENT_SCHEMA_VERSION,
    seq,
    at: input.at,
    caseId: input.caseId,
    action: input.action,
    ...(m === undefined || input.action === 'opened' || input.action === 'note' ? {} : { captureId: m.captureId, manifestSha256: m.manifestSha256, folder: m.folder }),
    ...(actor === undefined ? {} : { actor }),
    ...(input.performerRole === undefined ? {} : { performerRole: input.performerRole }),
    ...(note === undefined ? {} : { note }),
    members,
    root,
    prev,
  };
}

/**
 * What: Builds the next line of a case log and the members after it.
 * Why: One place computes sequence, link, members and root.
 * Security/quality: The first event must be "opened"; the previous line is
 *   taken exactly as written. Throws on any inconsistency, so nothing wrong
 *   is ever appended.
 */
export async function nextCaseLine(previousLine: string | undefined, members: readonly CaseMember[], input: CaseInput): Promise<{ readonly line: string; readonly members: CaseMember[] }> {
  if (previousLine === undefined) return nextCaseLineAfter(undefined, members, input);
  const last = JSON.parse(previousLine) as { seq?: unknown; caseId?: unknown };
  if (typeof last.seq !== 'number' || last.caseId !== input.caseId) throw new TypeError('The previous line is not an event of this case');
  return nextCaseLineAfter({ seq: last.seq, sha256: await sha256Hex(new TextEncoder().encode(previousLine)) }, members, input);
}

/**
 * What: Builds the next line from the previous line's number and hash
 *   instead of its text.
 * Why: An encrypted case keeps its log locked; its public seal holds each
 *   line's hash and the members' identifiers and manifest hashes, which is
 *   all that is needed to append, so captures can be added without any key
 *   that opens the case.
 * Security/quality: Same rules and output as nextCaseLine.
 */
export async function nextCaseLineAfter(previous: { readonly seq: number; readonly sha256: string } | undefined, members: readonly CaseMember[], input: CaseInput): Promise<{ readonly line: string; readonly members: CaseMember[] }> {
  if (!CASE_ACTIONS.includes(input.action)) throw new TypeError('Unknown case action');
  checkPerformerRole(input.performerRole);
  if (!UUID.test(input.caseId)) throw new TypeError('The case identifier must be a UUID');
  let seq = 1;
  let prev: string | null = null;
  if (previous === undefined) {
    if (input.action !== 'opened') throw new TypeError('A case log starts with "opened"');
  } else {
    if (!Number.isInteger(previous.seq) || previous.seq < 1 || !HEX64.test(previous.sha256)) throw new TypeError('Bad previous line');
    if (input.action === 'opened') throw new TypeError('The case is already open');
    seq = previous.seq + 1;
    prev = previous.sha256;
  }
  const after = apply(members, input.action, input.member);
  const unsigned = body(seq, input, after.length, await caseRoot(after), prev);
  const sha256 = await sha256Hex(new TextEncoder().encode(JSON.stringify(unsigned)));
  return { line: JSON.stringify({ ...unsigned, sha256 }), members: after };
}

/** Result of checking a case log. */
export interface CaseLogCheck {
  readonly ok: boolean;
  readonly events: readonly CaseEvent[];
  /** Captures in the case after the last valid event. */
  readonly members: readonly CaseMember[];
  readonly problem?: string;
}

/**
 * What: Checks a whole case log.
 * Why: Used by "case check" and by anyone who wants to repeat the check.
 * Security/quality: Every line must parse, follow in sequence, link to the
 *   one before, carry a correct own hash, belong to the case, keep the
 *   member list consistent, and state the member count and root that follow
 *   from the events. Any deviation stops the check with the line number.
 */
export async function checkCaseLog(text: string, caseId?: string): Promise<CaseLogCheck> {
  const lines = text.split('\n').filter((l) => l !== '');
  const events: CaseEvent[] = [];
  let members: CaseMember[] = [];
  let previous: string | undefined;
  for (const [index, line] of lines.entries()) {
    const n = index + 1;
    let event: CaseEvent;
    try {
      event = JSON.parse(line) as CaseEvent;
    } catch {
      return { ok: false, events, members, problem: `line ${n}: not JSON` };
    }
    const { sha256, ...rest } = event;
    if ((await sha256Hex(new TextEncoder().encode(JSON.stringify(rest)))) !== sha256) return { ok: false, events, members, problem: `line ${n}: changed (own hash does not match)` };
    if (event.schema !== CASE_EVENT_SCHEMA || event.seq !== n) return { ok: false, events, members, problem: `line ${n}: wrong sequence or format` };
    const link = previous === undefined ? null : await sha256Hex(new TextEncoder().encode(previous));
    if (event.prev !== link) return { ok: false, events, members, problem: `line ${n}: link to the previous line is broken (line removed, inserted or changed)` };
    if (n === 1 && event.action !== 'opened') return { ok: false, events, members, problem: 'line 1: the log must start with "opened"' };
    if (n > 1 && event.action === 'opened') return { ok: false, events, members, problem: `line ${n}: "opened" twice` };
    if (caseId !== undefined && event.caseId !== caseId) return { ok: false, events, members, problem: `line ${n}: belongs to another case` };
    try {
      const member = event.captureId === undefined ? undefined : { captureId: event.captureId, manifestSha256: event.manifestSha256 ?? '', folder: event.folder ?? '' };
      members = apply(members, event.action, member);
    } catch (error) {
      return { ok: false, events, members, problem: `line ${n}: ${(error as Error).message}` };
    }
    if (event.members !== members.length || event.root !== (await caseRoot(members))) return { ok: false, events, members, problem: `line ${n}: member count or root does not follow from the events` };
    events.push(event);
    previous = line;
  }
  if (events.length === 0) return { ok: false, events, members, problem: 'empty log' };
  return { ok: true, events, members };
}

/** A proof that one capture was part of the case at one event. */
export interface CaseProof {
  readonly schema: typeof CASE_PROOF_SCHEMA;
  readonly schemaVersion: typeof CASE_PROOF_SCHEMA_VERSION;
  readonly caseId: string;
  readonly captureId: string;
  readonly manifestSha256: string;
  readonly index: number;
  readonly size: number;
  readonly path: readonly string[];
  readonly root: string;
  /** The case event (exact line) whose root the proof leads to. */
  readonly event: string;
  /** RFC 3161 time-stamp over that line, Base64, if there is one. */
  readonly timestamp?: string;
}

/**
 * What: Builds the inclusion proof of one capture at one event.
 * Why: Lets a single capture be shown to belong to the case.
 * Security/quality: The member list is rebuilt from the log up to the
 *   event, never taken from outside.
 */
export async function buildCaseProof(logText: string, captureId: string, seq?: number, timestamp?: Uint8Array): Promise<CaseProof> {
  const check = await checkCaseLog(logText);
  if (!check.ok) throw new Error(`The case log is not intact: ${check.problem ?? ''}`);
  const lines = logText.split('\n').filter((l) => l !== '');
  const at = seq ?? check.events.length;
  if (at < 1 || at > check.events.length) throw new RangeError('No such event');
  const upTo = await checkCaseLog(lines.slice(0, at).join('\n'));
  const sorted = sortedMembers(upTo.members);
  const index = sorted.findIndex((m) => m.captureId === captureId);
  if (index < 0) throw new Error('The capture was not in the case at that event');
  const leaves = await Promise.all(sorted.map((m) => caseLeaf(m)));
  const event = lines[at - 1] as string;
  const member = sorted[index] as CaseMember;
  return {
    schema: CASE_PROOF_SCHEMA,
    schemaVersion: CASE_PROOF_SCHEMA_VERSION,
    caseId: (check.events[0] as CaseEvent).caseId,
    captureId,
    manifestSha256: member.manifestSha256,
    index,
    size: sorted.length,
    path: (await inclusionPath(leaves, index)).map(hex),
    root: (JSON.parse(event) as CaseEvent).root,
    event,
    ...(timestamp === undefined ? {} : { timestamp: btoa(String.fromCharCode(...timestamp)) }),
  };
}

/**
 * What: Checks an inclusion proof on its own (without the case).
 * Why: The receiver of one capture can confirm it belonged to the case.
 * Security/quality: Checks the event line's own hash, that its root and
 *   member count match the proof, and the audit path. The time-stamp over
 *   the line is checked by the caller (it needs the trust store), as is the
 *   manifest of the capture against `manifestSha256`.
 */
/** Why a proof failed, for messages in the user's language. */
export type CaseProofProblem = 'format' | 'event-changed' | 'event-mismatch' | 'path' | 'stamp' | 'folder';

export async function verifyCaseProof(proof: CaseProof): Promise<{ readonly ok: boolean; readonly problem?: CaseProofProblem }> {
  if (proof.schema !== CASE_PROOF_SCHEMA || !HEX64.test(proof.manifestSha256) || !HEX64.test(proof.root) || !proof.path.every((p) => HEX64.test(p))) return { ok: false, problem: 'format' };
  let event: CaseEvent;
  try {
    event = JSON.parse(proof.event) as CaseEvent;
  } catch {
    return { ok: false, problem: 'format' };
  }
  const { sha256, ...rest } = event;
  if ((await sha256Hex(new TextEncoder().encode(JSON.stringify(rest)))) !== sha256) return { ok: false, problem: 'event-changed' };
  if (event.root !== proof.root || event.members !== proof.size || event.caseId !== proof.caseId) return { ok: false, problem: 'event-mismatch' };
  const leaf = await caseLeaf({ captureId: proof.captureId, manifestSha256: proof.manifestSha256 });
  const ok = await verifyInclusion(leaf, proof.index, proof.size, proof.path.map(unhex), unhex(proof.root));
  return ok ? { ok } : { ok, problem: 'path' };
}
