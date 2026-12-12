/**
 * What: Gets an RFC 3161 time-stamp for the manifest of a capture and checks
 *   it: matching digest and nonce, valid signature, a certificate chain up to
 *   a root the computer trusts, and a certificate meant for time-stamping.
 * Why: The time-stamp is the part of a capture that a third party can check
 *   on their own (for example with "openssl ts -verify"). Checking it right
 *   away means a broken or foreign answer is noticed at once.
 * Security/quality: Only the SHA-256 of manifest.json is sent, never page
 *   content or names. Authorities are tried in a fixed order; the first good
 *   answer wins. Every answer is checked before it is written. Requests use
 *   a time limit and refuse redirects and oversized answers. No credentials
 *   are sent.
 */
import { createHash, randomBytes, verify, X509Certificate } from 'node:crypto';
import { getCACertificates } from 'node:tls';
import { buildTimeStampRequest, checkTimeStamp, readTimeStampResponse, toHex, type TimeStampToken } from '@print-to-pdf/core';

/** A time-stamp authority. */
export interface Authority {
  readonly name: string;
  readonly url: string;
  /** True only if the user said it is a qualified (eIDAS) authority. */
  readonly qualified: boolean;
}

/**
 * Default authorities: free, not qualified. DigiCert is tried first because
 * its answers pass the standard check "openssl ts -verify", which third
 * parties are most likely to use; Sectigo answers fail that tool's
 * certificate-list check (a known quirk) and are the fallback. DigiCert only
 * answers over plain HTTP: an observer could see the digest, which reveals
 * nothing about the page, and the signed answer is checked either way.
 */
export const DEFAULT_AUTHORITIES: readonly Authority[] = Object.freeze([
  { name: 'DigiCert', url: 'http://timestamp.digicert.com', qualified: false },
  { name: 'Sectigo', url: 'https://timestamp.sectigo.com', qualified: false },
]);

/** Extended key usage for time-stamping certificates. */
const EKU_TIME_STAMPING = '1.3.6.1.5.5.7.3.8';
/** Largest answer accepted; real answers are about 6 KiB. */
const MAX_RESPONSE_BYTES = 256 * 1024;

/** The checked result of one time-stamp. */
export interface StampResult {
  readonly authority: Authority;
  readonly response: Uint8Array;
  readonly genTime: Date;
  readonly serial: string;
  /** Subject of the root certificate the chain ends in. */
  readonly root: string;
}

/**
 * What: Loads the root certificates this computer trusts.
 * Why: Uses Node's bundled list and the operating system's store, so no
 *   extra download is needed and company roots are respected.
 * Security/quality: Parsed once per call; unreadable entries are skipped.
 */
function trustedRoots(): X509Certificate[] {
  const pems = new Set<string>([...getCACertificates('default'), ...getCACertificates('system')]);
  const roots: X509Certificate[] = [];
  for (const pem of pems) {
    try {
      roots.push(new X509Certificate(pem));
    } catch {
      // A broken entry in the system store must not stop the check.
    }
  }
  return roots;
}

/**
 * What: Checks the signature over the signed attributes with the signing
 *   certificate.
 * Why: Proves that the authority, not someone in between, made the token.
 * Security/quality: Only RSA (PKCS #1 v1.5) and ECDSA are accepted; other
 *   schemes are refused rather than skipped.
 */
function signatureOk(token: TimeStampToken, cert: X509Certificate): boolean {
  const alg = token.signer.signatureAlgorithm;
  const rsa = alg === '1.2.840.113549.1.1.1' || /^1\.2\.840\.113549\.1\.1\.(11|12|13)$/u.test(alg);
  const ecdsa = /^1\.2\.840\.10045\.4\.3\.[234]$/u.test(alg);
  if (!rsa && !ecdsa) throw new Error(`Unsupported signature algorithm ${alg}`);
  return verify(token.signer.hash.replace('-', '').toLowerCase(), token.signer.signedAttributes, cert.publicKey, token.signer.signature);
}

/**
 * What: Finds the certificate that signed the token.
 * Why: The token names its signer by serial number or key identifier.
 * Security/quality: The signature check that follows confirms the choice.
 */
function signerCertificate(token: TimeStampToken, certs: readonly X509Certificate[]): X509Certificate {
  const serial = token.signer.serial;
  const found = certs.find((c) =>
    serial !== undefined
      ? c.serialNumber.toLowerCase().replace(/^0+/u, '') === serial.replace(/^0+/u, '')
      : certs.length === 1,
  );
  if (found === undefined) throw new Error('The signing certificate is missing from the time-stamp');
  return found;
}

/**
 * What: Walks from the signing certificate up to a trusted root.
 * Why: A valid signature is worth little if anyone could have made the key.
 * Security/quality: At most six steps; each step checks issuer name and
 *   signature, every issuer must be a CA certificate (basic constraints),
 *   and each certificate, the root included, must be valid at the stamped
 *   time. Without the CA check, the holder of any ordinary certificate from
 *   a trusted CA could issue a "time-stamp" certificate of their own.
 */
function chainRoot(signer: X509Certificate, extra: readonly X509Certificate[], roots: readonly X509Certificate[], at: Date): string {
  let current = signer;
  for (let depth = 0; depth < 6; depth += 1) {
    if (at < new Date(current.validFrom) || at > new Date(current.validTo)) {
      throw new Error('A certificate of the time-stamp was not valid at the stamped time');
    }
    const root = roots.find((r) => r.ca && current.checkIssued(r) && current.verify(r.publicKey));
    if (root !== undefined) {
      if (at < new Date(root.validFrom) || at > new Date(root.validTo)) throw new Error('The root certificate was not valid at the stamped time');
      return root.subject.replace(/\n/gu, ', ');
    }
    const next = extra.find((c) => c !== current && c.ca && current.checkIssued(c) && current.verify(c.publicKey));
    if (next === undefined) break;
    current = next;
  }
  throw new Error('The time-stamp certificate does not lead to a trusted root');
}

/**
 * What: Fully checks one time-stamp answer against digest and nonce.
 * Why: Shared by fresh requests and by checking saved ".tsr" files.
 * Security/quality: Throws on the first problem, with a short reason.
 */
export async function verifyTimeStamp(response: Uint8Array, digest: Uint8Array, nonce?: Uint8Array): Promise<{ token: TimeStampToken; root: string }> {
  const token = readTimeStampResponse(response);
  await checkTimeStamp(token, digest, nonce);
  const certs = token.certificates.map((der) => new X509Certificate(der));
  const signer = signerCertificate(token, certs);
  if (!signatureOk(token, signer)) throw new Error('The signature of the time-stamp is not valid');
  if (!(signer.keyUsage ?? []).includes(EKU_TIME_STAMPING)) throw new Error('The certificate is not meant for time-stamps');
  const root = chainRoot(signer, certs, trustedRoots(), token.genTime);
  return { token, root };
}

/**
 * What: Sends one request to one authority and returns the raw answer.
 * Why: Kept apart so tests can replace the network.
 * Security/quality: Time limit, no redirects, size limit, content type check.
 */
export async function postRequest(url: string, body: Uint8Array, timeoutMs: number): Promise<Uint8Array> {
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/timestamp-query', accept: 'application/timestamp-reply' },
    body: new Uint8Array(body),
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const type = response.headers.get('content-type') ?? '';
  if (!type.startsWith('application/timestamp-reply')) throw new Error(`Unexpected answer type ${type || '(none)'}`);
  const length = Number(response.headers.get('content-length') ?? '0');
  if (length > MAX_RESPONSE_BYTES) throw new Error('Answer too large');
  // Read piece by piece and stop at the limit: an answer without a length
  // (or with a false one) must not fill the memory.
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = response.body?.getReader();
  if (reader === undefined) throw new Error('Empty answer');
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
  return new Uint8Array(Buffer.concat(chunks));
}

/**
 * What: Time-stamps a file's bytes, trying each authority in turn.
 * Why: One authority may be down; the next one is asked.
 * Security/quality: Each answer is fully checked before it is accepted;
 *   reasons for failed attempts are returned for the summary.
 */
export async function stampBytes(
  data: Uint8Array,
  authorities: readonly Authority[],
  options: { readonly timeoutMs?: number; readonly post?: typeof postRequest } = {},
): Promise<{ result?: StampResult; errors: string[] }> {
  const digest = createHash('sha256').update(data).digest();
  const post = options.post ?? postRequest;
  const errors: string[] = [];
  for (const authority of authorities) {
    const nonce = randomBytes(8);
    try {
      const response = await post(authority.url, buildTimeStampRequest(digest, nonce), options.timeoutMs ?? 15_000);
      const { token, root } = await verifyTimeStamp(response, digest, nonce);
      return { result: { authority, response, genTime: token.genTime, serial: token.serial, root }, errors };
    } catch (error) {
      errors.push(`${authority.name}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  return { errors };
}

export { toHex };
