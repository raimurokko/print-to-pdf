/**
 * What: Adds an event (handed over, exported, checked …) to the chain of
 *   custody of a capture: "<id>_custody.jsonl" next to the folder or ZIP.
 * Why: What happens to a capture after it was made must be documented step
 *   by step (Berkeley Protocol, court practice). The capture itself is never
 *   touched.
 * Security/quality: An event is only added to an intact chain: the whole
 *   chain is checked first, and a broken one is refused rather than
 *   extended. The event names the SHA-256 of the manifest as it is now, so
 *   a later change of the capture shows. Appending opens the file in append
 *   mode only; nothing is rewritten.
 */
import { createHash } from 'node:crypto';
import { appendFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { checkCustody, custodyFileName, custodyStampFolder, custodyStampName, formatIsoWithOffset, localOffsetMinutes, MANIFEST_NAME, nextCustodyLine, TIMESTAMP_NAME, type CustodyAction, type CustodyEvent, type PerformerRole } from '@print-to-pdf/core';
import { openCapture } from './check.ts';

/**
 * Gets a checked RFC 3161 time-stamp over the bytes of one chain line;
 * undefined if no authority answered.
 */
export type LineStamper = (line: Uint8Array) => Promise<{ readonly response: Uint8Array; readonly genTime: Date } | undefined>;

/**
 * What: Time-stamps one line of the chain and saves the answer as
 *   "<id>_custody/<seq>.tsr" next to the chain.
 * Why: A time-stamp per event fixes when each line existed, so the chain
 *   cannot be rewritten later with earlier times (see the module comment).
 * Security/quality: Only the SHA-256 of the line goes to the authority
 *   (the stamper hashes it). The answer is checked by the stamper before it
 *   is written; files are created with "must not exist". A failed stamp
 *   leaves the event in place and is reported, never hidden.
 */
export async function stampCustodyLine(side: string, id: string, seq: number, line: string, stamp: LineStamper): Promise<Date | undefined> {
  const result = await stamp(new TextEncoder().encode(line));
  if (result === undefined) return undefined;
  const folder = join(side, custodyStampFolder(id));
  await mkdir(folder, { recursive: true, mode: 0o755 });
  await writeFile(join(folder, custodyStampName(seq)), result.response, { flag: 'wx', mode: 0o644 });
  return result.genTime;
}

/** Why an event could not be added. */
export class CustodyError extends Error {
  readonly reason: 'no-chain' | 'broken' | 'no-manifest';
  constructor(reason: CustodyError['reason'], message: string) {
    super(message);
    this.name = 'CustodyError';
    this.reason = reason;
  }
}

/**
 * What: Checks the chain and appends one event.
 * Why: Entry point of "print-to-pdf custody".
 * Security/quality: See the module comment; captures made before chains
 *   existed get no chain afterwards (a "captured" event written today would
 *   be untrue).
 */
export async function addCustodyEvent(
  capturePath: string,
  event: { readonly action: CustodyAction; readonly actor?: string; readonly performerRole?: PerformerRole; readonly target?: string; readonly note?: string; readonly result?: string },
  now: Date = new Date(),
  stamp?: LineStamper,
): Promise<{ file: string; event: CustodyEvent; stampedAt?: Date; stampFailed?: true }> {
  const source = await openCapture(capturePath);
  const file = join(dirname(capturePath), custodyFileName(source.id ?? basename(capturePath)));
  const manifest = await source.read(MANIFEST_NAME);
  if (manifest === undefined) throw new CustodyError('no-manifest', MANIFEST_NAME);
  const text = await readFile(file, 'utf8').catch(() => undefined);
  if (text === undefined) throw new CustodyError('no-chain', file);
  const manifestSha256 = createHash('sha256').update(manifest).digest('hex');
  const parsed = JSON.parse(new TextDecoder().decode(manifest)) as { captureId?: unknown };
  const captureId = typeof parsed.captureId === 'string' ? parsed.captureId : '';
  const check = await checkCustody(text, { captureId });
  if (!check.ok) throw new CustodyError('broken', check.problem ?? 'broken');
  const last = text.split('\n').filter((l) => l !== '').pop();
  const tsr = await source.read(TIMESTAMP_NAME);
  const line = await nextCustodyLine(last, {
    at: formatIsoWithOffset(now, localOffsetMinutes(now)),
    captureId,
    action: event.action,
    ...(event.actor === undefined ? {} : { actor: event.actor }),
    ...(event.performerRole === undefined ? {} : { performerRole: event.performerRole }),
    ...(event.target === undefined ? {} : { target: event.target }),
    ...(event.note === undefined ? {} : { note: event.note }),
    ...(event.result === undefined ? {} : { result: event.result }),
    manifestSha256,
    ...(tsr === undefined ? {} : { timestampSha256: createHash('sha256').update(tsr).digest('hex') }),
  });
  await appendFile(file, `${line}\n`, { mode: 0o644 });
  const added = JSON.parse(line) as CustodyEvent;
  if (stamp === undefined) return { file, event: added };
  const stampedAt = await stampCustodyLine(dirname(capturePath), source.id ?? basename(capturePath), added.seq, line, stamp);
  return stampedAt === undefined ? { file, event: added, stampFailed: true } : { file, event: added, stampedAt };
}
