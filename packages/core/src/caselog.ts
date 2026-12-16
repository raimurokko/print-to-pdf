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
import { checkLineRef, checkPairs, checkPerformerRole, type LineRef, type PerformerRole } from './custody.ts';
import { deviceEntryProblem, deviceRegister, isDeviceId, REVOKE_REASONS, type RegisteredDeviceEntry, type RevokeReason } from './device.ts';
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

/**
 * Things that happen to a case. "added" and "removed" change the members;
 * all others leave members and root as they are. "custody" mirrors one
 * event of a capture's own chain, so the stamped case log also anchors the
 * chains; "role-assigned"/"role-revoked" record who has which part
 * (recorded and checked, not enforced); "device-added"/"device-revoked"
 * keep the device register (key-holder lines, always signed).
 */
export const CASE_ACTIONS = ['opened', 'added', 'removed', 'note', 'custody', 'handed-over', 'received', 'exported', 'opened-read', 'rekeyed', 'shares-created', 'shares-combined', 'role-assigned', 'role-revoked', 'device-added', 'device-revoked'] as const;
export type CaseAction = (typeof CASE_ACTIONS)[number];

/** Another case named by a "rekeyed" event (the old or the new one). */
export interface OtherCase {
  readonly caseId: string;
  /** Its last Merkle root at the time. */
  readonly root: string;
}

/** Threshold and number of key shares (never the shares themselves). */
export interface ShareCount {
  readonly k: number;
  readonly n: number;
}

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
  /** Recipient of a hand-over, in words. */
  readonly target?: string;
  /** Place or system in words. */
  readonly location?: string;
  /** For "custody": the new line of the capture's chain. */
  readonly custodyHead?: LineRef;
  /** For "received": the "handed-over" event it answers. */
  readonly answers?: LineRef;
  /** For "exported": SHA-256 of what was written. */
  readonly resultSha256?: string;
  /** For "rekeyed": the case on the other side. */
  readonly otherCase?: OtherCase;
  /** For "shares-created" and "shares-combined". */
  readonly shares?: ShareCount;
  /** For "device-added": the device and its public key. */
  readonly registeredDevice?: RegisteredDeviceEntry;
  /** For "device-revoked": the device that is blocked from now on. */
  readonly revokedDevice?: string;
  /** For "device-revoked": why. */
  readonly reason?: RevokeReason;
  /** Device that wrote and signed this line, if it had a device key. */
  readonly device?: string;
  /** Random value on key-holder lines, so a signature made before the
   * line can never fit a line rebuilt from public data. */
  readonly nonce?: string;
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
  /** For "custody": the capture whose chain moved on. */
  readonly captureId?: string;
  readonly target?: string;
  readonly location?: string;
  readonly custodyHead?: LineRef;
  readonly answers?: LineRef;
  readonly resultSha256?: string;
  readonly otherCase?: OtherCase;
  readonly shares?: ShareCount;
  readonly registeredDevice?: RegisteredDeviceEntry;
  readonly revokedDevice?: string;
  readonly reason?: RevokeReason;
  readonly device?: string;
  readonly nonce?: string;
}

const HEX64 = /^[0-9a-f]{64}$/u;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const MAX_TEXT = 500;
/** Random value of a key-holder line: 16 bytes as hex. */
const NONCE = /^[0-9a-f]{32}$/u;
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
  if (action !== 'added' && action !== 'removed') return [...members];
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

/** Which optional fields each action may carry beyond actor, role and note. */
const FIELDS: Readonly<Record<CaseAction, readonly string[]>> = {
  opened: [],
  added: ['custodyHead'],
  removed: [],
  note: [],
  custody: ['captureId', 'custodyHead', 'location'],
  'handed-over': ['target', 'location'],
  received: ['answers', 'location'],
  exported: ['resultSha256', 'target'],
  'opened-read': ['location'],
  rekeyed: ['otherCase'],
  'shares-created': ['shares'],
  'shares-combined': ['shares'],
  'role-assigned': [],
  'role-revoked': [],
  'device-added': ['registeredDevice', 'target'],
  'device-revoked': ['revokedDevice', 'reason'],
};
const OPTIONAL = ['captureId', 'target', 'location', 'custodyHead', 'answers', 'resultSha256', 'otherCase', 'shares', 'registeredDevice', 'revokedDevice', 'reason'] as const;

/**
 * What: Checks that an event carries what its action needs and nothing
 *   that belongs to another action.
 * Why: Used when writing and when checking, so a hand-crafted line with a
 *   misleading field (say, a receipt on an "exported" event) is refused.
 * Security/quality: Every required field is checked for form (UUID, hex,
 *   counts); a "custody" event must name a current member. Returns a short
 *   English reason or undefined.
 */
function fieldProblem(e: { readonly action: CaseAction; readonly actor?: string | undefined; readonly performerRole?: PerformerRole | undefined; readonly target?: string | undefined; readonly captureId?: string | undefined; readonly custodyHead?: LineRef | undefined; readonly answers?: LineRef | undefined; readonly resultSha256?: string | undefined; readonly otherCase?: OtherCase | undefined; readonly shares?: ShareCount | undefined; readonly location?: string | undefined; readonly registeredDevice?: RegisteredDeviceEntry | undefined; readonly revokedDevice?: string | undefined; readonly reason?: string | undefined; readonly nonce?: string | undefined }, members: readonly CaseMember[]): string | undefined {
  const allowed = FIELDS[e.action];
  for (const f of OPTIONAL) {
    if (f === 'captureId' && (e.action === 'added' || e.action === 'removed')) continue;
    if (e[f] !== undefined && !allowed.includes(f)) return `"${e.action}" cannot carry ${f}`;
  }
  switch (e.action) {
    case 'custody':
      if (e.captureId === undefined || !members.some((m) => m.captureId === e.captureId)) return 'a custody event must name a capture in the case';
      if (e.custodyHead === undefined) return 'a custody event must name the line of the chain';
      break;
    case 'handed-over':
      if (e.target === undefined) return 'a hand-over needs a recipient';
      break;
    case 'received':
      if (e.answers === undefined) return 'a receipt must name the hand-over it answers';
      break;
    case 'exported':
      if (e.resultSha256 === undefined || !HEX64.test(e.resultSha256)) return 'an export must name the hash of what was written';
      break;
    case 'rekeyed':
      if (e.otherCase === undefined || !UUID.test(e.otherCase.caseId) || !HEX64.test(e.otherCase.root)) return 'a rekey must name the other case and its root';
      break;
    case 'shares-created':
    case 'shares-combined': {
      const sh = e.shares;
      if (sh === undefined || !Number.isInteger(sh.k) || !Number.isInteger(sh.n) || sh.k < 1 || sh.n > 255 || sh.k > sh.n) return 'key shares need a threshold and a count';
      break;
    }
    case 'role-assigned':
    case 'role-revoked':
      if (e.actor === undefined || e.performerRole === undefined) return 'a role change needs a person and a role';
      break;
    case 'device-added': {
      const problem = deviceEntryProblem(e.registeredDevice);
      if (problem !== undefined) return problem;
      if (e.nonce === undefined) return 'a device registration is a key-holder line and needs its random value';
      break;
    }
    case 'device-revoked':
      if (!isDeviceId(e.revokedDevice)) return 'a revocation must name the device';
      if (e.reason === undefined || !(REVOKE_REASONS as readonly string[]).includes(e.reason)) return 'a revocation needs a reason';
      if (e.nonce === undefined) return 'a revocation is a key-holder line and needs its random value';
      break;
    default:
      break;
  }
  return undefined;
}

/** Keys a case log line may have, in the order they are written. */
const CASE_KEYS = ['schema', 'schemaVersion', 'seq', 'at', 'caseId', 'action', 'captureId', 'manifestSha256', 'folder', 'actor', 'performerRole', 'note', 'target', 'location', 'custodyHead', 'answers', 'resultSha256', 'otherCase', 'shares', 'registeredDevice', 'revokedDevice', 'reason', 'device', 'nonce', 'members', 'root', 'prev', 'sha256'] as const;

/**
 * What: Checks the form of one parsed case log line: known keys only, free
 *   texts as clean strings, nested objects with exactly their own keys.
 * Why: A hashed line proves only that it was not changed afterwards; a
 *   hand-made line could otherwise carry unknown keys, objects instead of
 *   texts, or control characters that reach the terminal in reports.
 * Security/quality: Texts must be unchanged by the writer's cleaning, so
 *   what is shown is what was hashed. Returns a short English reason.
 */
function caseShapeProblem(event: Record<string, unknown>): string | undefined {
  for (const key of Object.keys(event)) if (!(CASE_KEYS as readonly string[]).includes(key)) return `unknown field ${key}`;
  if (typeof event.at !== 'string' || Number.isNaN(Date.parse(event.at))) return 'bad time';
  for (const key of ['actor', 'note', 'target', 'location'] as const) {
    const v = event[key];
    if (v !== undefined && (typeof v !== 'string' || free(v) !== v)) return `bad text in ${key}`;
  }
  if (event.folder !== undefined && typeof event.folder !== 'string') return 'bad folder';
  const only = (value: unknown, keys: readonly string[]): boolean => value === undefined || (typeof value === 'object' && value !== null && Object.keys(value).every((k) => keys.includes(k)));
  if (!only(event.custodyHead, ['seq', 'sha256']) || !only(event.answers, ['seq', 'sha256']) || !only(event.otherCase, ['caseId', 'root']) || !only(event.shares, ['k', 'n'])) return 'unknown field in a nested value';
  if (event.device !== undefined && !isDeviceId(event.device)) return 'bad device identifier';
  if (event.nonce !== undefined && (typeof event.nonce !== 'string' || !NONCE.test(event.nonce))) return 'bad random value';
  const label = (event.registeredDevice as { label?: unknown } | undefined)?.label;
  if (label !== undefined && (typeof label !== 'string' || free(label) !== label)) return 'bad text in the device label';
  return undefined;
}

/** The event without its own hash, in fixed key order. */
function body(seq: number, input: CaseInput, members: number, root: string, prev: string | null): Omit<CaseEvent, 'sha256'> {
  const actor = free(input.actor);
  const note = free(input.note);
  const target = free(input.target);
  const location = free(input.location);
  const m = input.member;
  const custodyHead = checkLineRef(input.custodyHead);
  const answers = checkLineRef(input.answers);
  const d = input.registeredDevice;
  const label = free(d?.label);
  return {
    schema: CASE_EVENT_SCHEMA,
    schemaVersion: CASE_EVENT_SCHEMA_VERSION,
    seq,
    at: input.at,
    caseId: input.caseId,
    action: input.action,
    ...(m === undefined || (input.action !== 'added' && input.action !== 'removed') ? {} : { captureId: m.captureId, manifestSha256: m.manifestSha256, folder: m.folder }),
    ...(input.action === 'custody' && input.captureId !== undefined ? { captureId: input.captureId } : {}),
    ...(actor === undefined ? {} : { actor }),
    ...(input.performerRole === undefined ? {} : { performerRole: input.performerRole }),
    ...(note === undefined ? {} : { note }),
    ...(target === undefined ? {} : { target }),
    ...(location === undefined ? {} : { location }),
    ...(custodyHead === undefined ? {} : { custodyHead }),
    ...(answers === undefined ? {} : { answers }),
    ...(input.resultSha256 === undefined ? {} : { resultSha256: input.resultSha256 }),
    ...(input.otherCase === undefined ? {} : { otherCase: { caseId: input.otherCase.caseId, root: input.otherCase.root } }),
    ...(input.shares === undefined ? {} : { shares: { k: input.shares.k, n: input.shares.n } }),
    ...(d === undefined ? {} : { registeredDevice: { deviceId: d.deviceId, alg: d.alg, publicKey: d.publicKey, kinds: [...d.kinds], ...(label === undefined ? {} : { label }) } }),
    ...(input.revokedDevice === undefined ? {} : { revokedDevice: input.revokedDevice }),
    ...(input.reason === undefined ? {} : { reason: input.reason }),
    ...(input.device === undefined ? {} : { device: input.device }),
    ...(input.nonce === undefined ? {} : { nonce: input.nonce }),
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
  if (input.device !== undefined && !isDeviceId(input.device)) throw new TypeError('Bad device identifier');
  if (input.nonce !== undefined && !NONCE.test(input.nonce)) throw new TypeError('Bad random value');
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
  const problem = fieldProblem({ ...input, actor: free(input.actor), target: free(input.target) }, members);
  if (problem !== undefined) throw new TypeError(problem);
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
  /** Case-wide hand-overs that no receipt answers yet. */
  readonly openHandovers?: readonly number[];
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
    if (!(CASE_ACTIONS as readonly string[]).includes(event.action)) return { ok: false, events, members, problem: `line ${n}: unknown action` };
    const shape = caseShapeProblem(event as unknown as Record<string, unknown>);
    if (shape !== undefined) return { ok: false, events, members, problem: `line ${n}: ${shape}` };
    try {
      checkPerformerRole(event.performerRole);
      checkLineRef(event.custodyHead);
      checkLineRef(event.answers);
    } catch {
      return { ok: false, events, members, problem: `line ${n}: bad role or line reference` };
    }
    const fieldError = fieldProblem(event, members);
    if (fieldError !== undefined) return { ok: false, events, members, problem: `line ${n}: ${fieldError}` };
    try {
      const changes = event.action === 'added' || event.action === 'removed';
      if (!changes && (event.manifestSha256 !== undefined || event.folder !== undefined)) throw new TypeError('only "added" and "removed" name a manifest and folder');
      const member = !changes || event.captureId === undefined ? undefined : { captureId: event.captureId, manifestSha256: event.manifestSha256 ?? '', folder: event.folder ?? '' };
      members = apply(members, event.action, member);
    } catch (error) {
      return { ok: false, events, members, problem: `line ${n}: ${(error as Error).message}` };
    }
    if (event.members !== members.length || event.root !== (await caseRoot(members))) return { ok: false, events, members, problem: `line ${n}: member count or root does not follow from the events` };
    events.push(event);
    previous = line;
  }
  if (events.length === 0) return { ok: false, events, members, problem: 'empty log' };
  const pairs = checkPairs(events);
  if (pairs.problem !== undefined) return { ok: false, events, members, problem: pairs.problem };
  const register = deviceRegister(events);
  if (register.problem !== undefined) return { ok: false, events, members, problem: register.problem };
  return { ok: true, events, members, openHandovers: pairs.open };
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

/** One remark of the role check: an event that does not fit the roles. */
export interface RoleHint {
  /** Where the event is: the case log, or the chain of one capture. */
  readonly source: 'case' | 'custody';
  readonly captureId?: string;
  readonly seq: number;
  /** "not-assigned": the person did not have this role then; "no-actor": no person named. */
  readonly kind: 'not-assigned' | 'no-actor';
  readonly actor?: string;
  readonly performerRole?: PerformerRole;
}

/** The parts of an event the role check reads. */
interface RoleEvent {
  readonly seq: number;
  readonly at: string;
  readonly action: string;
  readonly actor?: string;
  readonly performerRole?: PerformerRole;
}

/**
 * What: Case-log actions the tool may write without naming a person
 *   (opening for reading, key shares, a new key, the device register).
 * Why: Such a line without an actor is not a gap in the record, so it gets
 *   no "no person named" hint. When a person is named, the role they state
 *   is checked like any other line.
 * Security/quality: Only the missing-person hint is dropped; a role not
 *   held at the time is still reported, so these lines cannot be used to
 *   act in a role unnoticed.
 */
const AUTOMATIC_ACTIONS: ReadonlySet<string> = new Set(['opened-read', 'shares-created', 'shares-combined', 'rekeyed', 'device-added', 'device-revoked']);

/**
 * What: Compares the roles named in events with the roles assigned in the
 *   case ("role-assigned"/"role-revoked") at the time of each event.
 * Why: A local tool cannot stop anyone from naming any role. It can show
 *   where the agreed division of work was not kept, which is what a reader
 *   of the record needs to know.
 * Security/quality: Only remarks, never errors; nothing is reported while
 *   the case has no assignment at all, so cases that do not use roles are
 *   not flooded. Times are compared as instants (Date.parse), so events
 *   from chains and from the log can be mixed. Names are compared exactly
 *   as written (after the cleaning done when the line was made).
 */
export function roleHints(caseEvents: readonly RoleEvent[], chains: readonly { readonly captureId: string; readonly events: readonly RoleEvent[] }[] = []): RoleHint[] {
  const changes = caseEvents.filter((e) => e.action === 'role-assigned' || e.action === 'role-revoked');
  if (changes.length === 0) return [];
  // For chain events the changes are taken in time order, so clocks that
  // ran differently on two devices do not hide a change. A change in the
  // same second as an event counts as already made (times have whole
  // seconds); remarks only, so this edge is accepted.
  const byTime = [...changes].sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
  const firstAt = Date.parse(byTime[0]?.at ?? '');
  const heldAt = (actor: string, role: PerformerRole, when: number, seq: number | undefined): boolean => {
    let held = false;
    for (const c of seq !== undefined ? changes : byTime) {
      // Changes in the log count up to the event itself; for chain events,
      // all changes made at or before the event's time.
      if (seq !== undefined ? c.seq > seq : Date.parse(c.at) > when) break;
      if (c.actor === actor && c.performerRole === role) held = c.action === 'role-assigned';
    }
    return held;
  };
  const hints: RoleHint[] = [];
  const look = (e: RoleEvent, source: 'case' | 'custody', captureId?: string): void => {
    // Role changes are the reference; "custody" only mirrors a chain event,
    // which is checked itself in its chain.
    if (e.action === 'role-assigned' || e.action === 'role-revoked' || e.action === 'custody') return;
    const when = Date.parse(e.at);
    if (source === 'case' ? e.seq < (changes[0]?.seq ?? 0) : when < firstAt) return;
    const where = { source, ...(captureId === undefined ? {} : { captureId }), seq: e.seq };
    if (e.actor === undefined) {
      // A line the tool writes on its own may name nobody; that is no gap.
      if (AUTOMATIC_ACTIONS.has(e.action)) return;
      hints.push({ ...where, kind: 'no-actor', ...(e.performerRole === undefined ? {} : { performerRole: e.performerRole }) });
      return;
    }
    if (e.performerRole !== undefined && !heldAt(e.actor, e.performerRole, when, source === 'case' ? e.seq : undefined)) hints.push({ ...where, kind: 'not-assigned', actor: e.actor, performerRole: e.performerRole });
  };
  for (const e of caseEvents) look(e, 'case');
  for (const chain of chains) for (const e of chain.events) look(e, 'custody', chain.captureId);
  return hints;
}
