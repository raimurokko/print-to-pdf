/**
 * What: The library that splits a case key into shares, with one share made
 *   wrong on request, and with a copy of everything secret it saw.
 * Why: Shares that do not give the key back lock the owner out for good, and
 *   nobody would notice before they are needed. The tool must notice before
 *   it puts the case in place. What a run says must never hold any of it,
 *   also if the run fails before it has written a share.
 * Security/quality: Test fixture only, never part of the tool; loaded by
 *   placerun.ts alone. Without a planned fault the library's own result is
 *   passed on as it is; putting shares together is always left to it.
 */
import { createHash } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import { split as real } from 'shamir-secret-sharing';

export * from 'shamir-secret-sharing';

/** Number of the share that comes out wrong (1 is the first); 0 for none. */
export const FAULT = { share: 0 };
/** File that gets a line for each split: the secret, its hash and the shares (see saysNothingSecret). */
export const SEEN: { copy: string | undefined } = { copy: undefined };

/** Splits a secret; the planned share differs in one bit. */
export const split: typeof real = async (...args) => {
  const parts = await real(...args);
  const secret = args[0];
  const base64 = (data: Uint8Array): string => Buffer.from(data).toString('base64');
  const kept = [Buffer.from(secret).toString('latin1'), base64(secret), createHash('sha256').update(secret).digest('hex'), ...parts.map(base64)];
  const part = parts[FAULT.share - 1];
  // The first byte belongs to the secret, the last one only numbers the share.
  if (part !== undefined) part[0] = (part[0] as number) ^ 1;
  if (SEEN.copy !== undefined) appendFileSync(SEEN.copy, `${JSON.stringify([...kept, ...parts.map(base64)])}\n`);
  return parts;
};
