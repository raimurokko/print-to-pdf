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
 *   a time limit and refuse redirects and oversized answers. Log-in data is
 *   only sent to the authority the user chose, only over HTTPS (checked
 *   when the options are read), and is scrubbed from every error text.
 */
import { createHash, randomBytes, verify, X509Certificate } from 'node:crypto';
import { request as httpsRequest } from 'node:https';
import { getCACertificates } from 'node:tls';
import type { Socket } from 'node:net';
import { activeProxy, openThroughProxy } from './netpath.ts';
import { buildTimeStampRequest, checkTimeStamp, readTimeStampResponse, toHex, type TimeStampToken } from '@print-to-pdf/core';
import { scrubSecret, type AuthSpec, type Credentials } from './secrets.ts';

/** A time-stamp authority. */
export interface Authority {
  readonly name: string;
  readonly url: string;
  /** True only if the user said it is a qualified (eIDAS) authority. */
  readonly qualified: boolean;
  /** How to log in; holds references only, never the secret. */
  readonly auth?: AuthSpec;
  /** True for the free authorities built into this tool. */
  readonly builtIn?: boolean;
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
  { name: 'DigiCert', url: 'http://timestamp.digicert.com', qualified: false, builtIn: true },
  { name: 'Sectigo', url: 'https://timestamp.sectigo.com', qualified: false, builtIn: true },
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
  /** Signing certificate first, then the other certificates of the token. */
  readonly chain: readonly X509Certificate[];
  /** The token says it is a qualified time-stamp (ETSI EN 319 422). */
  readonly qualifiedStatement: boolean;
  /** Certificate from the EU trusted list the chain was anchored to, if any. */
  readonly anchor?: X509Certificate;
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
/**
 * Extra anchors for qualified time-stamps: certificates the EU trusted lists
 * name for qualified time-stamp services (see trustedlist.ts).
 */
export type AnchorSource = (chain: readonly X509Certificate[]) => Promise<{ certificates: X509Certificate[]; problem?: string }>;

/**
 * What: Walks from the signing certificate to a certificate named by a
 *   trusted list.
 * Why: Qualified authorities in the EU often chain up to roots that no
 *   operating system ships; for them the trusted list is the anchor.
 * Security/quality: An anchor counts if it is the very certificate (same
 *   bytes, or same subject and key) or a CA that issued and signed the
 *   current one. Every certificate on the way must be valid at the
 *   stamped time; at most six steps.
 */
function anchorRoot(signer: X509Certificate, extra: readonly X509Certificate[], anchors: readonly X509Certificate[], at: Date): { label: string; anchor: X509Certificate } {
  const same = (a: X509Certificate, b: X509Certificate): boolean =>
    a.raw.equals(b.raw) || (a.subject === b.subject && a.publicKey.export({ type: 'spki', format: 'der' }).equals(b.publicKey.export({ type: 'spki', format: 'der' })));
  let current = signer;
  for (let depth = 0; depth < 6; depth += 1) {
    if (at < new Date(current.validFrom) || at > new Date(current.validTo)) throw new Error('A certificate of the time-stamp was not valid at the stamped time');
    const direct = anchors.find((a) => same(a, current));
    if (direct !== undefined) return { label: `EU trusted list: ${direct.subject.replace(/\n/gu, ', ')}`, anchor: direct };
    const issuer = anchors.find((a) => a.ca && current.checkIssued(a) && current.verify(a.publicKey));
    if (issuer !== undefined) {
      if (at < new Date(issuer.validFrom) || at > new Date(issuer.validTo)) throw new Error('The listed certificate was not valid at the stamped time');
      return { label: `EU trusted list: ${issuer.subject.replace(/\n/gu, ', ')}`, anchor: issuer };
    }
    const next = extra.find((c) => c !== current && c.ca && current.checkIssued(c) && current.verify(c.publicKey));
    if (next === undefined) break;
    current = next;
  }
  throw new Error('The time-stamp certificate leads neither to a trusted root nor to the EU trusted list');
}

export async function verifyTimeStamp(
  response: Uint8Array,
  digest: Uint8Array,
  nonce?: Uint8Array,
  anchors?: AnchorSource,
): Promise<{ token: TimeStampToken; root: string; chain: X509Certificate[]; anchor?: X509Certificate }> {
  const token = readTimeStampResponse(response);
  await checkTimeStamp(token, digest, nonce);
  const certs = token.certificates.map((der) => new X509Certificate(der));
  const signer = signerCertificate(token, certs);
  if (!signatureOk(token, signer)) throw new Error('The signature of the time-stamp is not valid');
  if (!(signer.keyUsage ?? []).includes(EKU_TIME_STAMPING)) throw new Error('The certificate is not meant for time-stamps');
  const chain = [signer, ...certs.filter((c) => c !== signer)];
  let root: string;
  let anchor: X509Certificate | undefined;
  try {
    root = chainRoot(signer, certs, trustedRoots(), token.genTime);
  } catch (error) {
    if (anchors === undefined) throw new Error(`${(error as Error).message} (the EU trusted lists were not asked)`);
    const listed = await anchors(chain);
    try {
      const found = anchorRoot(signer, certs, listed.certificates, token.genTime);
      root = found.label;
      anchor = found.anchor;
    } catch (second) {
      throw new Error(listed.problem === undefined ? (second as Error).message : `${(second as Error).message} (${listed.problem})`);
    }
  }
  // Signer first, then the other certificates of the token: the trusted
  // lists may name the signing unit or a CA above it.
  return anchor === undefined ? { token, root, chain } : { token, root, chain, anchor };
}

/** Headers of every time-stamp request. */
const REQUEST_HEADERS = { 'content-type': 'application/timestamp-query', accept: 'application/timestamp-reply' } as const;

/**
 * What: Reads an answer body piece by piece up to the size limit.
 * Why: Shared by both ways of sending a request.
 * Security/quality: Stops at the limit, so an answer without a length (or
 *   with a false one) cannot fill the memory.
 */
async function readLimited(body: AsyncIterable<Uint8Array>, stop: () => void): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const value of body) {
    size += value.length;
    if (size > MAX_RESPONSE_BYTES) {
      stop();
      throw new Error('Answer too large');
    }
    chunks.push(value);
  }
  if (size === 0) throw new Error('Empty answer');
  return new Uint8Array(Buffer.concat(chunks));
}

/**
 * What: Checks status, type and announced length of an answer.
 * Why: Shared by both ways of sending a request.
 * Security/quality: Anything but 200 with the time-stamp type is refused;
 *   redirects count as errors.
 */
function checkAnswer(status: number, type: string, length: number): void {
  if (status < 200 || status > 299) throw new Error(`HTTP ${status}`);
  if (!type.startsWith('application/timestamp-reply')) throw new Error(`Unexpected answer type ${type || '(none)'}`);
  if (length > MAX_RESPONSE_BYTES) throw new Error('Answer too large');
}

/**
 * What: Sends a request with a client certificate (PKCS #12) over HTTPS.
 * Why: fetch() in Node cannot present a client certificate; node:https can.
 * Security/quality: Same rules as the plain request: time limit, no
 *   redirects, size limit. The server certificate is checked against the
 *   usual roots; `extraCa` exists for tests with a private test root. On
 *   the proxy path the connection (with the same TLS settings) is opened
 *   through the proxy, never directly.
 */
function postWithCertificate(url: string, body: Uint8Array, timeoutMs: number, credentials: Extract<Credentials, { kind: 'p12' }>, extraCa?: string): Promise<Uint8Array> {
  const ca = extraCa === undefined ? {} : { ca: [...getCACertificates('default'), extraCa] };
  const proxy = activeProxy();
  const viaProxy =
    proxy === undefined
      ? {}
      : {
          createConnection: (_options: unknown, done: (error: Error | null, socket?: Socket) => void) => {
            openThroughProxy(proxy, new URL(url), undefined, { pfx: Buffer.from(credentials.pfx), passphrase: credentials.passphrase, ...ca }).then(
              (socket) => done(null, socket),
              (error: unknown) => done(error as Error),
            );
            return undefined;
          },
        };
  return new Promise((resolve, reject) => {
    const req = httpsRequest(
      url,
      {
        method: 'POST',
        headers: { ...REQUEST_HEADERS, 'content-length': String(body.length) },
        pfx: Buffer.from(credentials.pfx),
        passphrase: credentials.passphrase,
        timeout: timeoutMs,
        ...ca,
        ...viaProxy,
      } as Parameters<typeof httpsRequest>[1],
      (res) => {
        try {
          checkAnswer(res.statusCode ?? 0, String(res.headers['content-type'] ?? ''), Number(res.headers['content-length'] ?? '0'));
        } catch (error) {
          res.destroy();
          reject(error as Error);
          return;
        }
        readLimited(res, () => res.destroy()).then(resolve, reject);
      },
    );
    req.on('timeout', () => req.destroy(new Error('Time limit reached')));
    req.on('error', reject);
    req.end(Buffer.from(body));
  });
}

/**
 * What: Sends one request to one authority and returns the raw answer.
 * Why: Kept apart so tests can replace the network.
 * Security/quality: Time limit, no redirects, size limit, content type
 *   check. With log-in data, the "Authorization" header or the client
 *   certificate is added, and any error text is scrubbed of the secret.
 */
export async function postRequest(url: string, body: Uint8Array, timeoutMs: number, credentials?: Credentials, extraCa?: string): Promise<Uint8Array> {
  try {
    if (credentials?.kind === 'p12') return await postWithCertificate(url, body, timeoutMs, credentials, extraCa);
    const response = await fetch(url, {
      method: 'POST',
      headers: credentials === undefined ? REQUEST_HEADERS : { ...REQUEST_HEADERS, authorization: credentials.header },
      body: new Uint8Array(body),
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
    checkAnswer(response.status, response.headers.get('content-type') ?? '', Number(response.headers.get('content-length') ?? '0'));
    if (response.body === null) throw new Error('Empty answer');
    const reader = response.body;
    return await readLimited(reader, () => void reader.cancel());
  } catch (error) {
    throw new Error(scrubSecret(error instanceof Error ? error.message : String(error), credentials));
  }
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
  options: { readonly timeoutMs?: number; readonly post?: typeof postRequest; readonly credentials?: Credentials; readonly anchors?: AnchorSource } = {},
): Promise<{ result?: StampResult; errors: string[] }> {
  const digest = createHash('sha256').update(data).digest();
  const post = options.post ?? postRequest;
  const errors: string[] = [];
  for (const authority of authorities) {
    const nonce = randomBytes(8);
    try {
      // Log-in data belongs to the authority the user chose and is never
      // sent to the built-in ones.
      const credentials = authority.auth === undefined ? undefined : options.credentials;
      const response = await post(authority.url, buildTimeStampRequest(digest, nonce), options.timeoutMs ?? 15_000, credentials);
      // Trusted-list anchors only for the user's own authority; the built-in
      // ones chain to roots every system knows.
      const { token, root, chain, anchor } = await verifyTimeStamp(response, digest, nonce, authority.builtIn === true ? undefined : options.anchors);
      const result = { authority, response, genTime: token.genTime, serial: token.serial, root, chain, qualifiedStatement: token.qualifiedStatement };
      return { result: anchor === undefined ? result : { ...result, anchor }, errors };
    } catch (error) {
      errors.push(`${authority.name}: ${scrubSecret(error instanceof Error ? error.message : String(error), options.credentials)}`);
    }
  }
  return { errors };
}

export { toHex };
