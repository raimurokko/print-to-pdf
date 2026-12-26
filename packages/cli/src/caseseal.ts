/**
 * What: Checks an encrypted case without any key: the seal chain, the files
 *   it lists, time-stamps, destruction lines and the signature of the
 *   public state.
 * Why: Courts, partners and capture devices must be able to confirm a case
 *   is whole without being able to read it.
 * Security/quality: Read-only; reports problems instead of repairing them.
 */

import { readdir, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { CASE_FILE, caseRoot } from '@print-to-pdf/core';
import { checkSignatures, STAMP_NAME, takeSnapshot, type SignatureCheck, type SigningInfo, type Snapshot } from './casesign.ts';
import { verifyTimeStamp } from './timestamp.ts';
import type { TrustedLists } from './trustedlist.ts';
import { CryptError, FORMAT_V2, INFO_AGE, ITEMS, KEYS, KEY_FOLDERS, LOG_AGE, LOG_DIR, PENDING_FILE, RECIPIENTS, SEAL_FILE, SEAL_STAMPS, type SealLine, isKeyFile, sha, linesOf } from './caseformat.ts';

/** Result of checking an encrypted case without a key. */
export interface SealCheck {
  readonly ok: boolean;
  readonly caseId?: string;
  readonly events: number;
  readonly members: number;
  readonly root?: string;
  readonly stamps: { readonly valid: number; readonly invalid: number; readonly last?: Date; readonly extraInvalid?: number; /** Chain stamps that did not fit their line when the case was encrypted (from the first "locked" line). */ readonly chainInvalid?: number };
  readonly problem?: string;
  /** Set if the case was destroyed by destroying its keys. */
  readonly destroyed?: { readonly at: string; readonly stampedAt?: Date; readonly unfinished?: true };
  /** The signatures of the public state (see casesign.ts). */
  readonly signature?: SignatureCheck;
  /** True if everything but the signature is in order (chain, files, stamps). */
  readonly structuralOk?: boolean;
  /** True if a key holder's step was cut short (a journal is waiting). */
  readonly pending?: true;
  /** Encrypted files the seal does not cover (left by an interrupted capture, or planted); never opened. */
  readonly unlisted?: readonly string[];
  /**
   * Device findings the case had when it was encrypted on purpose despite
   * them (from the first "locked" line, covered by the hash chain and the
   * signature), so a check without a key never reports a silent "OK".
   */
  readonly acceptedDeviceFindings?: number;
}

/**
 * What: Tells whether a folder holds files that only an encrypted case has.
 * Why: case.json alone decides nothing: someone could strip its
 *   "encrypted" field so that later captures are written in plain text.
 * Security/quality: Read-only; callers refuse plain-case work on such a
 *   folder.
 */
export async function hasEncryptedFiles(dir: string): Promise<boolean> {
  for (const name of [SEAL_FILE, INFO_AGE, LOG_AGE, KEYS, RECIPIENTS]) if (await stat(join(dir, name)).then(() => true, () => false)) return true;
  return false;
}

/** True if the folder holds an encrypted case. */
export async function isEncryptedCase(dir: string): Promise<boolean> {
  try {
    return (JSON.parse(await readFile(join(dir, CASE_FILE), 'utf8')) as { encrypted?: unknown }).encrypted !== undefined;
  } catch {
    return false;
  }
}

/**
 * What: Checks an encrypted case without any key.
 * Why: Anyone (a court, a partner) can confirm that the locked case is
 *   whole, complete as sealed and dated, without being able to read it.
 * Security/quality: The seal chain and own hashes; member counts and roots
 *   in order; each encrypted file against its hash; each public stamp
 *   against the hash of its log line, with times never going back.
 */
export async function checkSeal(dir: string, lists?: TrustedLists, fingerprint?: string, given?: Snapshot): Promise<SealCheck> {
  const empty = { events: 0, members: 0, stamps: { valid: 0, invalid: 0 } };
  // The public part is read once; the caller may pass what it read itself,
  // so that what is checked is exactly what it then uses.
  let snapshot: Snapshot;
  try {
    snapshot = given ?? (await takeSnapshot(dir));
  } catch {
    return { ...empty, ok: false, problem: `${SEAL_FILE}, ${CASE_FILE} or a recipient file missing or unreadable` };
  }
  // A step a key holder left half done is finished by the next change
  // (or by opening); until then the case is reported as such.
  if (await stat(join(dir, PENDING_FILE)).then(() => true, () => false)) return { ...empty, ok: false, pending: true, problem: `a step was cut short (${PENDING_FILE}); the next command that changes or opens the case finishes it if it is signed, or drops it` };
  const text = snapshot.sealText;
  const lines = linesOf(text);
  const seals: SealLine[] = [];
  let previous: string | undefined;
  for (const [i, line] of lines.entries()) {
    let s: SealLine;
    try {
      s = JSON.parse(line) as SealLine;
    } catch {
      return { ...empty, ok: false, problem: `line ${i + 1}: not JSON` };
    }
    const { sha256, ...rest } = s;
    if (sha(JSON.stringify(rest)) !== sha256 || s.seq !== i + 1 || s.schema !== 'print-to-pdf/case-seal') return { ...empty, ok: false, problem: `line ${i + 1}: changed or out of order` };
    if (s.prev !== (previous === undefined ? null : sha(previous))) return { ...empty, ok: false, problem: `line ${i + 1}: link broken` };
    if (seals.length > 0 && s.caseId !== (seals[0] as SealLine).caseId) return { ...empty, ok: false, problem: `line ${i + 1}: another case` };
    seals.push(s);
    previous = line;
  }
  // The roots must follow from the public leaves of the event lines. Seals
  // written before leaves were added (version 0.18) carry none; for them
  // the roots are checked when the case is opened.
  let members: Array<{ captureId: string; manifestSha256: string; folder: string }> = [];
  const withLeaves = seals.some((x) => x.change !== undefined) || seals.every((x) => x.members === 0);
  for (const s of withLeaves ? seals.filter((x) => x.action === 'event') : []) {
    if (s.change === 'added' && s.captureId !== undefined && s.manifestSha256 !== undefined) members.push({ captureId: s.captureId, manifestSha256: s.manifestSha256, folder: 'x' });
    if (s.change === 'removed') members = members.filter((m) => m.captureId !== s.captureId);
    if (s.members !== members.length || s.root !== (await caseRoot(members))) return { ...empty, ok: false, problem: `line ${s.seq}: member count or root does not follow from the seal` };
  }
  // The last line with a file list is the current state: the last
  // "locked" line, or a final "destroyed" line after which nothing may
  // follow and whose destroyed key files must be gone.
  const locked = [...seals].reverse().find((s) => s.action === 'locked' || s.action === 'destroyed');
  if (locked?.files === undefined) return { ...empty, ok: false, problem: 'no "locked" line' };
  // A destruction must be the last line; it must name every key file the
  // case had (and only key files), and afterwards no key folder and no
  // plain working folder may exist. Leftovers mean the destruction did not
  // finish (or keys came back, for example from a backup): reported, never
  // passed as a clean destruction.
  const destroyedLine = seals.find((s) => s.action === 'destroyed');
  let unfinished: string | undefined;
  if (destroyedLine !== undefined) {
    if (destroyedLine !== seals[seals.length - 1]) return { ...empty, ok: false, problem: `line ${destroyedLine.seq}: lines follow the destruction` };
    const named = new Set(destroyedLine.destroyed ?? []);
    for (const name of named) {
      if (!isKeyFile(name) || /(^|\/)\.\.(\/|$)/u.test(name)) return { ...empty, ok: false, problem: `bad file name ${name}` };
    }
    const before = [...seals].reverse().find((s) => s.action === 'locked');
    for (const name of Object.keys(before?.files ?? {})) {
      if (isKeyFile(name) && !named.has(name)) return { ...empty, ok: false, problem: `${name}: key file not listed as destroyed` };
    }
    for (const name of Object.keys(destroyedLine.files ?? {})) {
      if (isKeyFile(name)) return { ...empty, ok: false, problem: `${name}: key file listed as kept` };
    }
    const left = await leftovers(dir);
    if (left.length > 0) unfinished = left.join(', ');
  }
  for (const [name, hash] of Object.entries(locked.files)) {
    if (/(^|\/)\.\.(\/|$)/u.test(name) || name.startsWith('/')) return { ...empty, ok: false, problem: `bad file name ${name}` };
    const data = await readFile(join(dir, name)).catch(() => undefined);
    if (data === undefined || sha(data) !== hash) return { ...empty, ok: false, problem: `${name}: missing or changed` };
  }
  let valid = 0;
  let invalid = 0;
  let last: Date | undefined;
  const events = seals.filter((s) => s.action === 'event');
  for (const [i, s] of events.entries()) {
    const tsr = await readFile(join(dir, SEAL_STAMPS, `${i + 1}.tsr`)).catch(() => undefined);
    if (tsr === undefined || s.eventSha256 === undefined) continue;
    try {
      const anchors = lists === undefined ? undefined : (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain);
      const { token } = await verifyTimeStamp(new Uint8Array(tsr), Buffer.from(s.eventSha256, 'hex'), undefined, anchors);
      if (last !== undefined && token.genTime.getTime() < last.getTime() - 1000) invalid += 1;
      else {
        valid += 1;
        last = token.genTime;
      }
    } catch {
      invalid += 1;
    }
  }
  // Further authorities' stamps and stamps added later must fit their
  // event too. They do not decide the check (the main stamp does), but one
  // that does not fit is reported, as in unencrypted cases.
  let extraInvalid = 0;
  const stampNames = await readdir(join(dir, SEAL_STAMPS)).catch(() => [] as string[]);
  for (const name of stampNames) {
    const m = /^(\d+)\.(?:[2-9]|late)\.tsr$/u.exec(name);
    const s = m === null ? undefined : events[Number(m[1]) - 1];
    if (m === null || s?.eventSha256 === undefined) continue;
    try {
      const anchors = lists === undefined ? undefined : (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain);
      await verifyTimeStamp(new Uint8Array(await readFile(join(dir, SEAL_STAMPS, name))), Buffer.from(s.eventSha256, 'hex'), undefined, anchors);
    } catch {
      extraInvalid += 1;
    }
  }
  // A stamp file for a seal line that does not exist means lines were cut
  // off the end (for example to hide a destruction).
  // The same holds for event stamps beyond the last event; other names do
  // not belong there at all.
  // Only names of time-stamps count; system files such as ".DS_Store" or
  // "._1.tsr" on sticks are ignored. A stamp over a seal line exists only
  // for a destruction line.
  for (const name of await readdir(join(dir, SEAL_STAMPS)).catch(() => [] as string[])) {
    if (!STAMP_NAME.test(name)) continue;
    const sealStamp = /^seal-(\d+)\.tsr$/u.exec(name);
    const eventStamp = /^(\d+)(?:\.[2-9]|\.late)?\.tsr$/u.exec(name);
    if (sealStamp !== null ? Number(sealStamp[1]) > lines.length || seals[Number(sealStamp[1]) - 1]?.action !== 'destroyed' : Number(eventStamp?.[1]) > events.length) {
      return { ...empty, ok: false, problem: `${SEAL_STAMPS}/${name}: time-stamp for a missing seal line` };
    }
  }
  // Encrypted files the seal does not list are reported and never opened.
  const unlisted: string[] = [];
  for (const folder of [ITEMS, LOG_DIR, KEYS, 'casekey']) {
    for (const n of await readdir(join(dir, folder)).catch(() => [] as string[])) if (!n.startsWith('.') && locked.files[`${folder}/${n}`] === undefined) unlisted.push(`${folder}/${n}`);
  }
  // A destruction line may carry its own time-stamp over the exact line.
  let destroyedStampedAt: Date | undefined;
  if (destroyedLine !== undefined) {
    const tsr = await readFile(join(dir, SEAL_STAMPS, `seal-${destroyedLine.seq}.tsr`)).catch(() => undefined);
    if (tsr !== undefined) {
      try {
        const anchors = lists === undefined ? undefined : (chain: Parameters<TrustedLists['anchors']>[0]) => lists.anchors(chain);
        destroyedStampedAt = (await verifyTimeStamp(new Uint8Array(tsr), Buffer.from(sha(lines[destroyedLine.seq - 1] as string), 'hex'), undefined, anchors)).token.genTime;
      } catch {
        invalid += 1;
      }
    }
  }
  // The newest signature must cover this state (and match the expected
  // fingerprint, when one is given).
  const signature = await checkSignatures(dir, locked.caseId, snapshot, lines, fingerprint);
  const structural = invalid === 0 && unfinished === undefined;
  // Counts in the first "locked" line, covered by the hash chain and the
  // signature: device findings accepted on purpose, and chain stamps that
  // did not fit their line (a warning; it never changes "ok").
  const first = seals.find((x) => x.action === 'locked');
  const count = (n: unknown): number | undefined => (typeof n === 'number' && Number.isInteger(n) && n > 0 ? n : undefined);
  const accepted = count(first?.deviceFindings);
  const chainInvalid = count(first?.chainInvalid);
  const problem = unfinished !== undefined ? `destruction unfinished; still present: ${unfinished}` : signature.problem === undefined ? undefined : `signature: ${signature.problem}${signature.detail === undefined ? '' : ` (${signature.detail})`}`;
  return {
    ok: structural && signature.problem === undefined,
    structuralOk: structural,
    ...(problem === undefined ? {} : { problem }),
    signature,
    caseId: locked.caseId,
    events: events.length,
    members: locked.members,
    root: locked.root,
    stamps: { valid, invalid, ...(last === undefined ? {} : { last }), ...(extraInvalid === 0 ? {} : { extraInvalid }), ...(chainInvalid === undefined ? {} : { chainInvalid }) },
    ...(destroyedLine === undefined ? {} : { destroyed: { at: destroyedLine.at, ...(destroyedStampedAt === undefined ? {} : { stampedAt: destroyedStampedAt }), ...(unfinished === undefined ? {} : { unfinished: true as const }) } }),
    ...(unlisted.length === 0 || destroyedLine !== undefined ? {} : { unlisted }),
    ...(accepted === undefined ? {} : { acceptedDeviceFindings: accepted }),
  };
}

/**
 * What: Lists what must not exist in a destroyed case: key folders and
 *   plain working folders (".work-*").
 * Why: Both would let someone read data that the seal says is destroyed.
 * Security/quality: Read-only; used by the seal check and to resume an
 *   unfinished destruction.
 */
export async function leftovers(dir: string): Promise<string[]> {
  const left: string[] = [];
  for (const f of KEY_FOLDERS) if (await stat(join(dir, f)).then(() => true, () => false)) left.push(`${f}/`);
  for (const n of await readdir(dir).catch(() => [] as string[])) if (n.startsWith('.work-')) left.push(`${n}/`);
  return left;
}

/** case.json of an encrypted case, as far as the commands read it. */
export interface CaseInfo {
  readonly caseId: string;
  readonly encrypted?: {
    readonly format?: string;
    readonly recipients?: ReadonlyArray<{ readonly id?: string; readonly kind?: string }>;
    readonly signing?: SigningInfo;
    readonly shares?: { readonly k: number; readonly n?: number; readonly variant?: string };
    readonly passphrase?: boolean;
  };
}

/** What a command learns about a case before it acts. */
export interface Inspected {
  readonly snapshot: Snapshot;
  readonly seal: SealCheck;
  readonly info: CaseInfo;
  readonly lines: readonly string[];
  readonly seals: readonly SealLine[];
}

/**
 * What: Reads the public part of an encrypted case once and applies one
 *   rule set: destroyed cases, broken seals, the format and, by choice of
 *   the command, the signature.
 * Why: Every command used to repeat these checks with small differences,
 *   and reviews found gaps exactly there. Here each command states its
 *   rule ("must-hold": stop on any signature problem; "may-fail": the
 *   command decides) and the rest is the same for all.
 * Security/quality:
 *   - A destruction line counts only when the signature holds (or the case
 *     has no signing key); otherwise it is reported as a signature problem.
 *   - The snapshot is the one later used for signing or encrypting, so a
 *     change in between cannot slip past the check.
 */
export async function inspectCase(dir: string, rule: { readonly signature: 'must-hold' | 'may-fail'; readonly format2?: boolean; readonly lists?: TrustedLists; readonly fingerprint?: string }): Promise<Inspected> {
  const snapshot = await takeSnapshot(dir).catch(() => {
    throw new CryptError('broken', 'case.json, the seal or a recipient file is missing or unreadable');
  });
  const seal = await checkSeal(dir, rule.lists, rule.fingerprint, snapshot);
  const info = JSON.parse(new TextDecoder().decode(snapshot.caseJson)) as CaseInfo;
  if (info.encrypted === undefined) throw new CryptError('not-encrypted', dir);
  if (seal.destroyed !== undefined) throw seal.signature?.state === 'invalid' ? new CryptError('signature', seal.signature.problem ?? 'unsigned-line') : new CryptError('destroyed', seal.destroyed.at);
  if (seal.structuralOk !== true) throw new CryptError('broken', seal.problem ?? 'seal');
  if (rule.format2 === true && info.encrypted.format !== FORMAT_V2) throw new CryptError('old-format', dir);
  if (rule.signature === 'must-hold' && seal.signature?.problem !== undefined) throw new CryptError('signature', seal.signature.problem);
  const lines = linesOf(snapshot.sealText);
  return { snapshot, seal, info, lines, seals: lines.map((l) => JSON.parse(l) as SealLine) };
}

