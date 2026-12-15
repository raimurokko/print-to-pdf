/**
 * What: Case files (Akten) on disk: open a case, take captures into it,
 *   record removals and notes, check the whole case, and build and check
 *   inclusion proofs for single captures. Each event of "case-log.jsonl" can
 *   carry its own RFC 3161 time-stamp in "case-log/<seq>.tsr".
 * Why: A case must show that it held exactly these captures at a given
 *   time: a capture taken out or slipped in later becomes visible, and one
 *   capture can be handed over with a proof that it belonged to the case
 *   (the log, root and proofs are built in core/caselog.ts).
 * Security/quality: A case is one folder that holds its captures, their
 *   custody chains and its log, so it can be copied, encrypted or checked
 *   as a whole. Captures are only taken in after they pass the folder check;
 *   "add" copies and never moves or changes the original; "remove" only
 *   records the event and deletes nothing. Every append re-reads and checks
 *   the log first, so a damaged log is never extended.
 */
import { createHash, randomUUID } from 'node:crypto';
import { appendFile, cp, mkdir, readdir, readFile, stat, writeFile } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import {
  buildCaseProof,
  CASE_FILE,
  CASE_LOG_FILE,
  CASE_STAMP_FOLDER,
  checkCaseLog,
  checkCustody,
  custodyFileName,
  custodyStampFolder,
  custodyStampName,
  formatIsoWithOffset,
  isBundleFolderName,
  localOffsetMinutes,
  MANIFEST_NAME,
  MAX_EVENT_STAMPS,
  nextCaseLine,
  nextCustodyLine,
  roleHints,
  TIMESTAMP_NAME,
  TOOL_NAME,
  TOOL_VERSION,
  verifyCaseProof,
  type CaseAction,
  type CaseEvent,
  type CaseMember,
  type CaseProof,
  type CaseProofProblem,
  type CustodyEvent,
  type LineRef,
  type PerformerRole,
  type RoleHint,
} from '@print-to-pdf/core';
import { checkFolder } from './check.ts';
import { stampCustodyLine, writeLineStamps, type LineStamper } from './custody.ts';
import { verifyTimeStamp } from './timestamp.ts';
import type { TrustedLists } from './trustedlist.ts';

/** Why a case operation failed; the message names files, never content. */
export class CaseError extends Error {
  readonly reason: 'not-a-case' | 'exists' | 'broken' | 'bad-capture' | 'not-found' | 'duplicate' | 'no-handover' | 'which-handover';
  constructor(reason: CaseError['reason'], message: string) {
    super(message);
    this.name = 'CaseError';
    this.reason = reason;
  }
}

/** Contents of case.json. */
interface CaseInfo {
  readonly schema: 'print-to-pdf/case';
  readonly schemaVersion: 1;
  readonly caseId: string;
  readonly title?: string;
  readonly createdAt: string;
  readonly tool: { readonly name: string; readonly version: string };
}

/** Current time as ISO 8601 with offset. */
function iso(now: Date): string {
  return formatIsoWithOffset(now, localOffsetMinutes(now));
}

/**
 * What: Reads case.json and the log, and checks the log.
 * Why: Every operation starts from a known-good state.
 * Security/quality: Refuses folders that are not cases and damaged logs.
 */
export async function readCase(dir: string): Promise<{ info: CaseInfo; lines: string[]; members: CaseMember[]; events: readonly CaseEvent[] }> {
  let info: CaseInfo;
  try {
    info = JSON.parse(await readFile(join(dir, CASE_FILE), 'utf8')) as CaseInfo;
  } catch {
    throw new CaseError('not-a-case', join(dir, CASE_FILE));
  }
  if (info.schema !== 'print-to-pdf/case') throw new CaseError('not-a-case', join(dir, CASE_FILE));
  const text = await readFile(join(dir, CASE_LOG_FILE), 'utf8').catch(() => '');
  const check = await checkCaseLog(text, info.caseId);
  if (!check.ok) throw new CaseError('broken', check.problem ?? 'broken');
  return { info, lines: text.split('\n').filter((l) => l !== ''), members: [...check.members], events: check.events };
}

/**
 * What: Appends one event and, if asked, time-stamps it.
 * Why: One place writes log lines and their stamps.
 * Security/quality: The stamp file is created new (never overwritten).
 */
type CaseFields = Omit<Parameters<typeof nextCaseLine>[2], 'at' | 'caseId'>;

async function append(dir: string, state: Awaited<ReturnType<typeof readCase>>, input: CaseFields, now: Date, stamp?: LineStamper): Promise<{ event: CaseEvent; stampedAt?: Date; stampFailed?: true }> {
  const next = await nextCaseLine(state.lines[state.lines.length - 1], state.members, { ...input, at: iso(now), caseId: state.info.caseId });
  await appendFile(join(dir, CASE_LOG_FILE), `${next.line}\n`, { mode: 0o644 });
  const event = JSON.parse(next.line) as CaseEvent;
  if (stamp === undefined) return { event };
  const got = await stamp(new TextEncoder().encode(next.line));
  if (got === undefined) return { event, stampFailed: true };
  await writeLineStamps(join(dir, CASE_STAMP_FOLDER), event.seq, got);
  return { event, stampedAt: got.genTime };
}

/**
 * What: The last line of a capture's chain in the case, as a reference.
 * Why: "added" and "custody" events name the chain's head, so the stamped
 *   case log fixes how far the chain had come.
 * Security/quality: The chain is checked against the capture first; a
 *   missing or broken chain gives no reference (and the check of the
 *   capture reports it).
 */
async function chainHead(dir: string, folder: string, captureId: string): Promise<LineRef | undefined> {
  const text = await readFile(join(dir, custodyFileName(folder)), 'utf8').catch(() => undefined);
  if (text === undefined) return undefined;
  const check = await checkCustody(text, { captureId });
  const last = check.events[check.events.length - 1];
  return check.ok && last !== undefined ? { seq: last.seq, sha256: last.sha256 } : undefined;
}

/**
 * What: The actor and role parts of an event, if given.
 * Why: Opening, adding, removing and notes take them the same way.
 * Security/quality: Never adds a name or role on its own; the role is
 *   checked again when the line is built (nextCaseLine).
 */
function who(options: { readonly actor?: string; readonly performerRole?: PerformerRole }): { actor?: string; performerRole?: PerformerRole } {
  return { ...(options.actor === undefined ? {} : { actor: options.actor }), ...(options.performerRole === undefined ? {} : { performerRole: options.performerRole }) };
}

/**
 * What: Opens a new case in an empty or new folder.
 * Why: The first event fixes the case's identity and time.
 * Security/quality: Refuses a folder that already holds files, so an
 *   existing case or collection is never overwritten.
 */
export async function initCase(dir: string, options: { title?: string; actor?: string; performerRole?: PerformerRole; now?: Date; stamp?: LineStamper } = {}): Promise<{ caseId: string; event: CaseEvent; stampedAt?: Date; stampFailed?: true }> {
  await mkdir(dir, { recursive: true });
  if ((await readdir(dir)).some((n) => !n.startsWith('.'))) throw new CaseError('exists', dir);
  const now = options.now ?? new Date();
  const title = options.title?.trim().slice(0, 200);
  const info: CaseInfo = {
    schema: 'print-to-pdf/case',
    schemaVersion: 1,
    caseId: randomUUID(),
    ...(title === undefined || title === '' ? {} : { title }),
    createdAt: iso(now),
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
  };
  await writeFile(join(dir, CASE_FILE), `${JSON.stringify(info, null, 2)}\n`, { flag: 'wx', mode: 0o644 });
  const done = await append(dir, { info, lines: [], members: [], events: [] }, { action: 'opened', ...who(options) }, now, options.stamp);
  return { caseId: info.caseId, ...done };
}

/**
 * What: Reads identifier and manifest hash of a capture folder.
 * Why: These two values form the capture's leaf in the Merkle tree.
 * Security/quality: Untrusted file; only the two values are used.
 */
async function memberOf(folder: string): Promise<CaseMember> {
  let manifest: Buffer;
  try {
    manifest = await readFile(join(folder, MANIFEST_NAME));
  } catch {
    throw new CaseError('bad-capture', folder);
  }
  const captureId = (JSON.parse(manifest.toString('utf8')) as { captureId?: unknown }).captureId;
  if (typeof captureId !== 'string') throw new CaseError('bad-capture', folder);
  return { captureId, manifestSha256: createHash('sha256').update(manifest).digest('hex'), folder: basename(folder) };
}

/**
 * What: Records a capture that was saved straight into the case.
 * Why: "--case" saves into the case folder; this adds the log line.
 * Security/quality: The capture must already lie inside the case.
 */
export async function recordCaptured(dir: string, folderName: string, options: { actor?: string; performerRole?: PerformerRole; now?: Date; stamp?: LineStamper } = {}): Promise<{ event: CaseEvent; stampedAt?: Date; stampFailed?: true }> {
  const state = await readCase(dir);
  const member = await memberOf(join(dir, folderName));
  const custodyHead = await chainHead(dir, folderName, member.captureId);
  return append(dir, state, { action: 'added', member, ...who(options), ...(custodyHead === undefined ? {} : { custodyHead }) }, options.now ?? new Date(), options.stamp);
}

/**
 * What: Takes an existing capture folder into the case as a copy, with its
 *   chain of custody next to it; the private record only when asked for.
 * Why: Captures made before the case existed can still be collected. An
 *   unencrypted case is passed on as it is, so a private record inside it
 *   (computer, user, network, possibly real name and IP) would travel with
 *   it; that must be a conscious choice.
 * Security/quality: The capture must pass the folder check first; the
 *   copy must not overwrite anything; the original is left as it is. A
 *   private record left behind is reported, so the user knows it exists.
 */
export async function addToCase(dir: string, capture: string, options: { actor?: string; performerRole?: PerformerRole; note?: string; now?: Date; stamp?: LineStamper; lists?: TrustedLists; withPrivateRecord?: boolean } = {}): Promise<{ event: CaseEvent; stampedAt?: Date; stampFailed?: true; privateRecordLeft?: true; chainNotContinued?: 'none' | 'broken'; copiedStampFailed?: number }> {
  const state = await readCase(dir);
  if (!(await stat(capture).then((s) => s.isDirectory(), () => false))) throw new CaseError('bad-capture', capture);
  const result = await checkFolder(capture, undefined, options.lists);
  if (!result.ok) throw new CaseError('bad-capture', capture);
  const member = await memberOf(capture);
  if (state.members.some((m) => m.captureId === member.captureId)) throw new CaseError('duplicate', member.captureId);
  const name = basename(capture);
  await cp(capture, join(dir, name), { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true });
  const side = dirname(capture);
  const exists = (p: string) => stat(p).then(() => true, () => false);
  for (const extra of [custodyFileName(name), custodyStampFolder(name), ...(options.withPrivateRecord === true ? [`${name}_private.json`] : [])]) {
    if (await exists(join(side, extra))) await cp(join(side, extra), join(dir, extra), { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true });
  }
  const privateRecordLeft = options.withPrivateRecord !== true && (await exists(join(side, `${name}_private.json`)));
  const now = options.now ?? new Date();
  // The copy continues the chain with "copied" (to this case); the event
  // in the case log then names that line as the chain's head.
  const copied = await continueCopiedChain(dir, name, member, state.info.caseId, now, options);
  const head = 'head' in copied ? copied.head : undefined;
  const added = await append(dir, state, { action: 'added', member, ...who(options), ...(options.note === undefined ? {} : { note: options.note }), ...(head === undefined ? {} : { custodyHead: head }) }, now, options.stamp);
  return {
    ...added,
    ...(privateRecordLeft ? { privateRecordLeft: true as const } : {}),
    ...('missing' in copied ? { chainNotContinued: copied.missing } : {}),
    ...('head' in copied && copied.stampFailed === true ? { copiedStampFailed: copied.head.seq } : {}),
  };
}

/**
 * What: Appends "copied" to the chain that was copied into the case.
 * Why: The chain must show that the capture moved into this case and when;
 *   the original's chain is left as it was, like the original itself.
 * Security/quality: Only an intact chain of this very capture is
 *   continued; the line names the case as target and the copy's manifest
 *   as result. Captures without a chain get none (a chain begun today
 *   would claim a "captured" that is not true).
 */
async function continueCopiedChain(dir: string, name: string, member: CaseMember, caseId: string, now: Date, options: { actor?: string; performerRole?: PerformerRole; stamp?: LineStamper }): Promise<{ head: LineRef; stampFailed?: true } | { missing: 'none' | 'broken'; stampFailed?: undefined }> {
  const file = join(dir, custodyFileName(name));
  const text = await readFile(file, 'utf8').catch(() => undefined);
  if (text === undefined) return { missing: 'none' };
  const check = await checkCustody(text, { captureId: member.captureId });
  if (!check.ok) return { missing: 'broken' };
  const lines = text.split('\n').filter((l) => l !== '');
  const tsr = await readFile(join(dir, name, TIMESTAMP_NAME)).catch(() => undefined);
  const line = await nextCustodyLine(lines[lines.length - 1], {
    at: iso(now),
    captureId: member.captureId,
    action: 'copied',
    ...who(options),
    target: `case ${caseId}`,
    manifestSha256: member.manifestSha256,
    ...(tsr === undefined ? {} : { timestampSha256: createHash('sha256').update(tsr).digest('hex') }),
    resultSha256: member.manifestSha256,
  });
  await appendFile(file, `${line}\n`, { mode: 0o644 });
  const event = JSON.parse(line) as CustodyEvent;
  const stampFailed = options.stamp !== undefined && (await stampCustodyLine(dir, name, event.seq, line, options.stamp)) === undefined;
  return { head: { seq: event.seq, sha256: event.sha256 }, ...(stampFailed ? { stampFailed: true as const } : {}) };
}

/**
 * What: Records in the case log that a member's chain moved on.
 * Why: Called after "print-to-pdf custody" on a capture inside a case, so
 *   the case log (stamped, and the Merkle history) anchors the chain too.
 * Security/quality: Only for unencrypted cases that hold the capture; the
 *   log is read and checked before the line is written.
 */
export async function recordChainHead(dir: string, captureId: string, head: LineRef, now: Date, stamp?: LineStamper): Promise<{ seq: number; stampedAt?: Date; stampFailed?: true } | undefined> {
  // A damaged log throws here, so the caller reports that the case was
  // not updated instead of staying silent.
  const state = await readCase(dir);
  if (!state.members.some((m) => m.captureId === captureId)) return undefined;
  const r = await append(dir, state, { action: 'custody', captureId, custodyHead: head }, now, stamp);
  return { seq: r.event.seq, ...(r.stampedAt === undefined ? {} : { stampedAt: r.stampedAt }), ...(r.stampFailed === undefined ? {} : { stampFailed: true }) };
}

/**
 * What: Records a hand-over of the whole case, its receipt, or a change of
 *   roles.
 * Why: Who had the case, and who was meant to do what, must be in the
 *   stamped log. A local tool cannot enforce roles; it records them and
 *   "case check" shows where they were not kept.
 * Security/quality: A receipt names the open hand-over it answers (the
 *   only open one unless a number is given); role changes need a person
 *   and one of the fixed roles. The core refuses anything else.
 */
export async function caseTransfer(
  dir: string,
  action: 'handed-over' | 'received' | 'role-assigned' | 'role-revoked',
  options: { actor?: string; performerRole?: PerformerRole; note?: string; target?: string; location?: string; answers?: number; now?: Date; stamp?: LineStamper },
): Promise<{ event: CaseEvent; stampedAt?: Date; stampFailed?: true }> {
  const state = await readCase(dir);
  let answers: LineRef | undefined;
  if (action === 'received') {
    const open = (await checkCaseLog(state.lines.join('\n'), state.info.caseId)).openHandovers ?? [];
    const seq = options.answers ?? (open.length === 1 ? open[0] : undefined);
    if (seq === undefined) throw new CaseError(open.length === 0 ? 'no-handover' : 'which-handover', open.join(', '));
    const event = state.events.find((e) => e.seq === seq);
    if (event === undefined || !open.includes(seq)) throw new CaseError('no-handover', String(seq));
    answers = { seq, sha256: event.sha256 };
  }
  return append(
    dir,
    state,
    {
      action,
      ...who(options),
      ...(options.note === undefined ? {} : { note: options.note }),
      ...(options.target === undefined ? {} : { target: options.target }),
      ...(options.location === undefined ? {} : { location: options.location }),
      ...(answers === undefined ? {} : { answers }),
    },
    options.now ?? new Date(),
    options.stamp,
  );
}

/**
 * What: Records that a capture leaves the case, or adds a note.
 * Why: Removal must be visible and explained, never silent.
 * Security/quality: Deletes nothing; the check then expects the folder to
 *   be gone and says so while it is still there.
 */
export async function removeOrNote(dir: string, action: 'removed' | 'note', options: { which?: string; actor?: string; performerRole?: PerformerRole; note?: string; now?: Date; stamp?: LineStamper }): Promise<{ event: CaseEvent; stampedAt?: Date; stampFailed?: true }> {
  const state = await readCase(dir);
  let member: CaseMember | undefined;
  if (action === 'removed') {
    member = state.members.find((m) => m.captureId === options.which || m.folder === options.which);
    if (member === undefined) throw new CaseError('not-found', options.which ?? '');
  }
  return append(dir, state, { action, ...(member === undefined ? {} : { member }), ...who(options), ...(options.note === undefined ? {} : { note: options.note }) }, options.now ?? new Date(), options.stamp);
}

/** Result of checking a case. */
export interface CaseCheck {
  readonly ok: boolean;
  readonly caseId?: string;
  readonly events: number;
  readonly members: number;
  readonly root?: string;
  readonly problem?: string;
  /** Members whose folder is missing (removed without an event). */
  readonly missing: readonly string[];
  /** Capture folders in the case that the log does not list. */
  readonly unlisted: readonly string[];
  /** Members whose manifest changed since they were added. */
  readonly changed: readonly string[];
  /** Members whose own folder check failed. */
  readonly invalid: readonly string[];
  readonly stamps: { readonly valid: number; readonly invalid: number; readonly last?: Date; readonly extraInvalid?: number };
  /** Members whose chain no longer holds the line the case log names. */
  readonly custodyMismatch?: readonly string[];
  /** Case-wide hand-overs without a receipt. */
  readonly openHandovers?: readonly number[];
  /** Events that do not fit the roles assigned in the case (remarks only). */
  readonly roleHints?: readonly RoleHint[];
}

/**
 * What: Checks a whole case: log, stamps, folders and every capture.
 * Why: One command answers "is this case complete and unchanged?".
 * Security/quality: The member list comes from the log only; folders are
 *   compared with it in both directions; every member gets the full folder
 *   check; each stamp must cover its exact line and times must not go back.
 */
export async function checkCase(dir: string, lists?: TrustedLists): Promise<CaseCheck> {
  const empty = { events: 0, members: 0, missing: [], unlisted: [], changed: [], invalid: [], stamps: { valid: 0, invalid: 0 } };
  let state: Awaited<ReturnType<typeof readCase>>;
  try {
    state = await readCase(dir);
  } catch (error) {
    return { ...empty, ok: false, problem: error instanceof CaseError ? `${error.reason}: ${error.message}` : (error as Error).message };
  }
  const names = await readdir(dir);
  const folders = names.filter(isBundleFolderName);
  const memberFolders = new Set(state.members.map((m) => m.folder));
  const missing = state.members.filter((m) => !folders.includes(m.folder)).map((m) => m.folder);
  const unlisted = folders.filter((f) => !memberFolders.has(f));
  const changed: string[] = [];
  const invalid: string[] = [];
  for (const m of state.members) {
    if (missing.includes(m.folder)) continue;
    const now = await memberOf(join(dir, m.folder)).catch(() => undefined);
    if (now === undefined || now.captureId !== m.captureId || now.manifestSha256 !== m.manifestSha256) {
      changed.push(m.folder);
      continue;
    }
    if (!(await checkFolder(join(dir, m.folder), undefined, lists)).ok) invalid.push(m.folder);
  }
  let valid = 0;
  let bad = 0;
  let extraInvalid = 0;
  let last: Date | undefined;
  const anchors = lists === undefined ? undefined : (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain);
  for (const [i, line] of state.lines.entries()) {
    const digest = createHash('sha256').update(line, 'utf8').digest();
    const tsr = await readFile(join(dir, CASE_STAMP_FOLDER, custodyStampName(i + 1))).catch(() => undefined);
    if (tsr !== undefined) {
      try {
        const { token } = await verifyTimeStamp(new Uint8Array(tsr), digest, undefined, anchors);
        if (last !== undefined && token.genTime.getTime() < last.getTime() - 1000) bad += 1;
        else {
          valid += 1;
          last = token.genTime;
        }
      } catch {
        bad += 1;
      }
    }
    // Further stamps from other authorities: each must fit the line; a bad
    // one is reported, the main stamp still decides the order.
    for (let n = 2; n <= MAX_EVENT_STAMPS; n += 1) {
      const more = await readFile(join(dir, CASE_STAMP_FOLDER, custodyStampName(i + 1, n))).catch(() => undefined);
      if (more === undefined) continue;
      await verifyTimeStamp(new Uint8Array(more), digest, undefined, anchors).catch(() => {
        extraInvalid += 1;
      });
    }
  }
  // Every chain head named in the log must still be in that chain, with
  // the same hash: a chain cut back or rewritten after it was anchored shows.
  const custodyMismatch = new Set<string>();
  const chains: { captureId: string; events: readonly CustodyEvent[] }[] = [];
  for (const m of state.members) {
    const text = await readFile(join(dir, custodyFileName(m.folder)), 'utf8').catch(() => undefined);
    const checked = text === undefined ? undefined : await checkCustody(text, { captureId: m.captureId });
    if (checked?.ok === true) chains.push({ captureId: m.captureId, events: checked.events });
    for (const e of state.events) {
      if (e.custodyHead === undefined || e.captureId !== m.captureId) continue;
      const named = checked?.events.find((x) => x.seq === e.custodyHead?.seq);
      if (checked?.ok !== true || named?.sha256 !== e.custodyHead.sha256) custodyMismatch.add(m.folder);
    }
  }
  const pairs = await checkCaseLog(state.lines.join('\n'), state.info.caseId);
  const hints = roleHints(state.events, chains);
  const lastEvent = state.events[state.events.length - 1];
  const ok = missing.length === 0 && unlisted.length === 0 && changed.length === 0 && invalid.length === 0 && bad === 0 && custodyMismatch.size === 0;
  return {
    ok,
    caseId: state.info.caseId,
    events: state.events.length,
    members: state.members.length,
    ...(lastEvent === undefined ? {} : { root: lastEvent.root }),
    missing,
    unlisted,
    changed,
    invalid,
    stamps: { valid, invalid: bad, ...(last === undefined ? {} : { last }), ...(extraInvalid === 0 ? {} : { extraInvalid }) },
    ...(custodyMismatch.size === 0 ? {} : { custodyMismatch: [...custodyMismatch] }),
    ...((pairs.openHandovers ?? []).length === 0 ? {} : { openHandovers: pairs.openHandovers }),
    ...(hints.length === 0 ? {} : { roleHints: hints }),
  };
}

/**
 * What: Builds the inclusion proof of one capture (by identifier or folder
 *   name) at the last event or at event `seq`.
 * Why: To hand over one capture with a proof that it belonged to the case.
 * Security/quality: Includes the event's own time-stamp, if there is one.
 */
export async function proveInCase(dir: string, which: string, seq?: number): Promise<CaseProof> {
  const state = await readCase(dir);
  const everyMember = new Map<string, string>();
  for (const e of state.events) if (e.captureId !== undefined && e.folder !== undefined) everyMember.set(e.folder, e.captureId);
  const captureId = everyMember.get(which) ?? which;
  const at = seq ?? state.events.length;
  const tsr = await readFile(join(dir, CASE_STAMP_FOLDER, `${at}.tsr`)).catch(() => undefined);
  return buildCaseProof(state.lines.join('\n'), captureId, at, tsr === undefined ? undefined : new Uint8Array(tsr));
}

/**
 * What: Checks a proof file, optionally against the capture folder.
 * Why: The receiver checks without the rest of the case.
 * Security/quality: Path, event hash and root (core); the event's stamp;
 *   and, with a folder, that its manifest has the hash named in the proof.
 */
export async function checkProof(proof: CaseProof, capture?: string, lists?: TrustedLists): Promise<{ ok: boolean; problem?: CaseProofProblem; detail?: string; stampedAt?: Date; manifest?: 'matches' | 'differs' }> {
  const core = await verifyCaseProof(proof);
  if (!core.ok) return core.problem === undefined ? { ok: false } : { ok: false, problem: core.problem };
  let stampedAt: Date | undefined;
  if (proof.timestamp !== undefined) {
    try {
      const anchors = lists === undefined ? undefined : (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain);
      stampedAt = (await verifyTimeStamp(new Uint8Array(Buffer.from(proof.timestamp, 'base64')), createHash('sha256').update(proof.event, 'utf8').digest(), undefined, anchors)).token.genTime;
    } catch (error) {
      return { ok: false, problem: 'stamp', detail: (error as Error).message };
    }
  }
  let manifest: 'matches' | 'differs' | undefined;
  if (capture !== undefined) {
    const m = await memberOf(capture).catch(() => undefined);
    manifest = m !== undefined && m.captureId === proof.captureId && m.manifestSha256 === proof.manifestSha256 ? 'matches' : 'differs';
  }
  return { ok: manifest !== 'differs', ...(manifest === 'differs' ? { problem: 'folder' as const } : {}), ...(stampedAt === undefined ? {} : { stampedAt }), ...(manifest === undefined ? {} : { manifest }) };
}
