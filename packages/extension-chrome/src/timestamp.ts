/**
 * What: Gets an RFC 3161 time-stamp for a capture's manifest.json from the
 *   extension, after the user has switched it on and allowed access to the
 *   two time-stamp authorities.
 * Why: Lets third parties confirm that a capture made in the browser
 *   existed at a given time, like captures from the command line.
 * Security/quality: Off by default. The authorities can only be reached
 *   after the user grants Chrome's optional host permission; without it the
 *   browser blocks the request. Only the SHA-256 of manifest.json is sent,
 *   never page content. The answer is checked for the right digest and
 *   nonce, a signed digest matching its content, and a valid signature by
 *   the key of the certificate inside the token (Web Crypto). That last
 *   check finds damaged tokens but cannot by itself stop a forged one: a
 *   forger could put their own certificate in. Protection against forgery
 *   comes from HTTPS (Sectigo is asked first) and from the full chain check
 *   up to a trusted root, which needs X.509 support the browser does not
 *   offer to extensions; "print-to-pdf validate" does it. An answer that
 *   came over plain HTTP is therefore reported as "check with validate".
 *   Redirects are refused and the answer size is capped.
 */
import { buildTimeStampRequest, checkTimeStamp, readTimeStampResponse, sha256Hex, verifyTokenSignature } from '@print-to-pdf/core';

/** Authorities, in the same order as on the command line. */
export const AUTHORITIES = [
  // Sectigo first: it answers over HTTPS. DigiCert only offers plain HTTP;
  // its answers are accepted only with a valid signature (see below).
  { name: 'Sectigo', url: 'https://timestamp.sectigo.com/' },
  { name: 'DigiCert', url: 'http://timestamp.digicert.com/' },
] as const;

/** Origins the user is asked to allow (must match the manifest's optional_host_permissions). */
export const AUTHORITY_ORIGINS = ['http://timestamp.digicert.com/*', 'https://timestamp.sectigo.com/*'];

/** Largest answer accepted; real answers are about 6 KiB. */
const MAX_RESPONSE_BYTES = 256 * 1024;
/** Time limit per authority. */
const TIMEOUT_MS = 15_000;

/**
 * What: Turns hex into bytes.
 * Why: The digest helper returns hex.
 * Security/quality: Only used on our own hash output.
 */
function fromHex(hex: string): Uint8Array {
  return Uint8Array.from(hex.match(/../gu) ?? [], (h) => Number.parseInt(h, 16));
}

/**
 * What: Reads a response body with a size limit.
 * Why: An answer without (or with a false) length must not fill memory.
 * Security/quality: Stops and cancels at the limit.
 */
async function limitedBody(response: Response): Promise<Uint8Array> {
  const reader = response.body?.getReader();
  if (reader === undefined) throw new Error('Empty answer');
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_RESPONSE_BYTES) {
      await reader.cancel();
      throw new Error('Answer too large');
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

/**
 * What: Time-stamps the manifest bytes, trying each authority in turn.
 * Why: One authority may be down.
 * Security/quality: Every answer is checked before it is returned; reasons
 *   for failed attempts are returned for the status message.
 */
export async function stampManifest(manifest: Uint8Array): Promise<{ response?: Uint8Array; authority?: string; overHttp?: boolean; errors: string[] }> {
  const digest = fromHex(await sha256Hex(manifest));
  const errors: string[] = [];
  for (const authority of AUTHORITIES) {
    const nonce = crypto.getRandomValues(new Uint8Array(8));
    try {
      const answer = await fetch(authority.url, {
        method: 'POST',
        headers: { 'content-type': 'application/timestamp-query' },
        body: new Uint8Array(buildTimeStampRequest(digest, nonce)),
        redirect: 'error',
        credentials: 'omit',
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (!answer.ok) throw new Error(`HTTP ${answer.status}`);
      if (!(answer.headers.get('content-type') ?? '').startsWith('application/timestamp-reply')) throw new Error('Unexpected answer type');
      const bytes = await limitedBody(answer);
      const token = readTimeStampResponse(bytes);
      await checkTimeStamp(token, digest, nonce);
      await verifyTokenSignature(token);
      return { response: bytes, authority: authority.name, overHttp: authority.url.startsWith('http:'), errors };
    } catch (error) {
      errors.push(`${authority.name}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  return { errors };
}
