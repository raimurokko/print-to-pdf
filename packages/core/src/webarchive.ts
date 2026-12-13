/**
 * What: Records every network answer while a page loads and packs them as a
 *   web archive: WARC 1.1 records, a CDXJ index and a WACZ 1.1 package.
 * Why: A WACZ can be replayed later (for example in ReplayWeb.page) and
 *   shows the page with its scripts and resources as they were delivered:
 *   stronger evidence than a picture of the page. WACZ is the format of the
 *   web archiving community (Webrecorder, Internet Archive tools).
 *   Built on web standards only (Web Crypto, CompressionStream), so the
 *   command line and the browser extension share it.
 * Security/quality: Only http(s) answers are recorded. In the user's own
 *   browser (extension), sign-in data in headers (Cookie, Authorization,
 *   Set-Cookie) is removed before anything is written. Sizes are capped per
 *   answer and in total; what is left out is counted. Header names and
 *   values are checked so no line breaks can be smuggled into records.
 *   Bodies are stored as the browser decoded them; encoding headers are
 *   removed and lengths set to match, so the archive stays consistent.
 */
import { redactClientAddress } from './clientaddress.ts';
import { sha256Hex } from './evidence.ts';
import { buildZip, compress, concatBytes } from './zipwrite.ts';

/** Random UUID from the platform's Web Crypto. */
const randomUUID = (): string => globalThis.crypto.randomUUID();

/**
 * What: Decodes base64 text into bytes.
 * Why: The protocol returns binary bodies as base64.
 * Security/quality: Invalid input throws.
 */
function fromBase64(text: string): Uint8Array {
  const binary = atob(text);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

/** Headers that carry sign-in data and are removed when asked to. */
const CREDENTIAL_HEADERS = /^(cookie|set-cookie|set-cookie2|authorization|proxy-authorization|www-authenticate|x-client-data)$|auth|token|csrf|xsrf|session|api-?key|secret|signature|credential|password/iu;

/** Query parameter names whose values are secrets (sign-in codes, signed links). */
const SECRET_PARAMS = /^(code|state|nonce|ticket|otp|sid|jwt|key|sig|hmac|x-amz-.*|x-goog-.*|awsaccesskeyid|expires)$|token|secret|signature|session|password|passwd|auth|credential|api-?key/iu;

/**
 * What: Removes headers that carry sign-in data.
 * Why: A web archive of the user's own view must not contain session
 *   cookies or tokens; whoever gets the archive could otherwise sign in as
 *   the user.
 * Security/quality: Matched by name, case-insensitive, by a fixed list and
 *   by name parts (auth, token, csrf, session, api-key, secret …), so
 *   vendor-specific headers are caught too.
 */
export function withoutCredentials(headers: ReadonlyArray<readonly [string, string]>): Array<[string, string]> {
  return headers.filter(([name]) => !CREDENTIAL_HEADERS.test(name)).map(([n, v]): [string, string] => [n, v]);
}

/**
 * What: Replaces the values of secret-looking query parameters (and any
 *   fragment) in an address with "REDACTED".
 * Why: Sign-in codes, access tokens and signed download links often travel
 *   in addresses; in an archive of the user's own view they must not be
 *   kept. The address stays recognisable for a reader.
 * Security/quality: Returns the input unchanged if it cannot be parsed or
 *   holds nothing secret; `changed` tells the caller to mark the record.
 */
export function redactUrlSecrets(url: string): { url: string; changed: boolean } {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { url, changed: false };
  }
  let changed = false;
  for (const name of [...new Set(parsed.searchParams.keys())]) {
    if (SECRET_PARAMS.test(name)) {
      parsed.searchParams.set(name, 'REDACTED');
      changed = true;
    }
  }
  if (parsed.hash !== '') {
    parsed.hash = 'REDACTED';
    changed = true;
  }
  if (parsed.username !== '' || parsed.password !== '') {
    parsed.username = '';
    parsed.password = '';
    changed = true;
  }
  // The user's own IP address, which some forwarding addresses contain.
  const withoutIp = redactClientAddress(changed ? parsed.href : url);
  if (withoutIp.changed) return withoutIp;
  return changed ? { url: parsed.href, changed } : { url, changed };
}

/** Headers whose values are addresses and are redacted like the target address. */
const URL_HEADERS = /^(location|referer|content-location|link)$/iu;

/** Largest single answer recorded (default; the extension uses less). */
const MAX_BODY = 50 * 1024 * 1024;
/** Largest total recorded per page (default; the extension uses less). */
const MAX_TOTAL = 300 * 1024 * 1024;
/** Largest request body kept when bodies are kept at all. */
const MAX_REQUEST_BODY = 1024 * 1024;

/** Options of the recorder. */
export interface RecorderOptions {
  /**
   * Archive of the user's own view: remove sign-in headers, drop request
   * bodies, redact secrets in addresses.
   */
  readonly stripCredentials?: boolean;
  /** Size limits in bytes (defaults: 50 MB per answer, 300 MB in total). */
  readonly maxBody?: number;
  readonly maxTotal?: number;
}

/** One request with its answer. */
export interface Exchange {
  readonly url: string;
  readonly method: string;
  readonly requestHeaders: ReadonlyArray<readonly [string, string]>;
  readonly requestBody?: Uint8Array;
  readonly status: number;
  readonly statusText: string;
  readonly responseHeaders: ReadonlyArray<readonly [string, string]>;
  readonly body: Uint8Array;
  readonly mime: string;
  readonly date: Date;
}

/** The part of a protocol session the recorder needs. */
export interface EventSession {
  on(event: string, handler: (params: any) => void): unknown;
  send(method: string, params?: Record<string, unknown>): Promise<unknown>;
}

/** Request state while waiting for its answer. */
interface Open {
  url: string;
  method: string;
  requestHeaders: Array<[string, string]>;
  requestBody?: Uint8Array;
  date: Date;
  response?: { status: number; statusText: string; headers: Array<[string, string]>; mime: string };
}

/**
 * What: Turns a protocol header object into a list of pairs.
 * Why: The protocol joins repeated headers (such as Set-Cookie) with line
 *   breaks; WARC needs one line per header.
 * Security/quality: Drops HTTP/2 pseudo headers and any name that is not a
 *   valid token; values lose control characters.
 */
export function headerPairs(headers: unknown): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  if (typeof headers !== 'object' || headers === null) return out;
  for (const [name, value] of Object.entries(headers as Record<string, unknown>)) {
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/u.test(name) || typeof value !== 'string') continue;
    for (const line of value.split('\n')) out.push([name, line.replace(/[\u0000-\u001f\u007f]/gu, ' ').trim()]);
  }
  return out;
}

/**
 * What: Marks a text body as UTF-8 in its headers.
 * Why: For text, the browser hands over the decoded characters, not the
 *   original bytes; they are stored as UTF-8. The charset must say so, or a
 *   replay would decode the bytes wrongly. A note header records that the
 *   body is not byte-identical with what the server sent.
 * Security/quality: Only the charset parameter changes; other headers stay.
 */
export function utf8Headers(headers: ReadonlyArray<readonly [string, string]>): Array<[string, string]> {
  const out = headers.map(([name, value]): [string, string] => {
    if (name.toLowerCase() !== 'content-type') return [name, value];
    const base = value.split(';').filter((part) => !/^\s*charset=/iu.test(part)).join(';').trim();
    return [name, `${base}; charset=utf-8`];
  });
  out.push(['X-Archive-Body-Note', 'text body decoded by the browser and stored as UTF-8']);
  return out;
}

/**
 * What: Records answers from a page's protocol session.
 * Why: Must start before the page is opened, so the main document is
 *   included.
 * Security/quality: Every promise is collected and awaited in finish(), so
 *   no body read is lost or left running.
 */
export class NetworkRecorder {
  private readonly session: EventSession;
  private readonly open = new Map<string, Open>();
  private readonly done: Exchange[] = [];
  private readonly reads: Array<Promise<void>> = [];
  private readonly strip: boolean;
  private readonly maxBody: number;
  private readonly maxTotal: number;
  private total = 0;
  /** Answers left out because of size limits or missing bodies. */
  skipped = 0;
  /** Records whose address or headers had secrets replaced. */
  redacted = 0;

  private constructor(session: EventSession, options: RecorderOptions) {
    this.session = session;
    this.strip = options.stripCredentials === true;
    this.maxBody = options.maxBody ?? MAX_BODY;
    this.maxTotal = options.maxTotal ?? MAX_TOTAL;
  }

  /**
   * What: Headers as they go into the archive.
   * Why: In the user's own view, sign-in headers are removed and addresses
   *   in Location/Referer headers are redacted like the target address.
   * Security/quality: Marks the record when something was replaced.
   */
  private headers(list: Array<[string, string]>): Array<[string, string]> {
    if (!this.strip) return list;
    let changed = false;
    const out = withoutCredentials(list).map(([name, value]): [string, string] => {
      if (!URL_HEADERS.test(name)) return [name, value];
      const r = redactUrlSecrets(value);
      changed ||= r.changed;
      return [name, r.url];
    });
    if (changed) out.push(['X-Archive-Redacted', 'secret values in addresses replaced']);
    return out;
  }

  /**
   * What: The address as it goes into the archive.
   * Why: See redactUrlSecrets; only in the user's own view.
   * Security/quality: Counts redactions for the record.
   */
  private address(url: string): string {
    if (!this.strip) return url;
    const r = redactUrlSecrets(url);
    if (r.changed) this.redacted += 1;
    return r.url;
  }

  /**
   * What: Starts recording on a session.
   * Why: Enables the network domain with buffers large enough for bodies.
   * Security/quality: Buffer sizes match the recorder's own limits. With
   *   `stripCredentials`, sign-in headers and request bodies are never
   *   stored and secrets in addresses are redacted.
   */
  static async start(session: EventSession, options: RecorderOptions = {}): Promise<NetworkRecorder> {
    const recorder = new NetworkRecorder(session, options);
    session.on('Network.requestWillBeSent', (p) => recorder.onRequest(p));
    session.on('Network.responseReceived', (p) => recorder.onResponse(p));
    // "responseReceivedExtraInfo" (raw headers with Set-Cookie) is not used:
    // it can arrive before or after the answer it belongs to and shares its
    // id with redirect hops, so its headers could end up on the wrong record.
    session.on('Network.loadingFinished', (p) => recorder.onFinished(p));
    session.on('Network.loadingFailed', (p) => recorder.open.delete(String(p?.requestId)));
    await session.send('Network.enable', { maxTotalBufferSize: recorder.maxTotal, maxResourceBufferSize: recorder.maxBody });
    return recorder;
  }

  /**
   * What: Notes a new request; a redirect closes the previous hop.
   * Why: Redirect answers have no body but belong in the archive.
   * Security/quality: Non-web schemes (data:, blob:) are ignored.
   */
  private onRequest(p: any): void {
    const id = String(p?.requestId);
    const previous = this.open.get(id);
    if (previous !== undefined && p?.redirectResponse !== undefined) {
      const r = p.redirectResponse;
      this.done.push({
        ...previous,
        status: Number(r.status) || 0,
        statusText: String(r.statusText ?? ''),
        responseHeaders: this.headers(headerPairs(r.headers)),
        body: new Uint8Array(0),
        mime: String(r.mimeType ?? ''),
      });
    }
    const url = String(p?.request?.url ?? '');
    if (!/^https?:\/\//iu.test(url)) {
      this.open.delete(id);
      return;
    }
    // Request bodies (form and API data) can hold passwords or tokens: in
    // the user's own view they are dropped and only their size is noted.
    const raw = typeof p?.request?.postData === 'string' ? new TextEncoder().encode(p.request.postData) : undefined;
    const postData = raw === undefined || this.strip || raw.length > MAX_REQUEST_BODY ? undefined : raw;
    const requestHeaders = this.headers(headerPairs(p?.request?.headers));
    if (raw !== undefined && postData === undefined) requestHeaders.push(['X-Archive-Request-Body-Removed', `${raw.length} bytes`]);
    this.open.set(id, {
      url: this.address(url),
      method: String(p?.request?.method ?? 'GET'),
      requestHeaders,
      ...(postData === undefined ? {} : { requestBody: postData }),
      date: typeof p?.wallTime === 'number' ? new Date(p.wallTime * 1000) : new Date(),
    });
  }

  /** Stores the answer's status and headers. */
  private onResponse(p: any): void {
    const entry = this.open.get(String(p?.requestId));
    const r = p?.response;
    if (entry === undefined || r === undefined) return;
    entry.response = { status: Number(r.status) || 0, statusText: String(r.statusText ?? ''), headers: this.headers(headerPairs(r.headers)), mime: String(r.mimeType ?? '') };
  }

  /**
   * What: Reads the body of a finished answer.
   * Why: Bodies are only available after loading finished.
   * Security/quality: Size limits apply before the body is kept.
   */
  private onFinished(p: any): void {
    const id = String(p?.requestId);
    const entry = this.open.get(id);
    this.open.delete(id);
    if (entry?.response === undefined) return;
    const response = entry.response;
    // Skip what is too large before fetching it, so it never fills memory.
    const announced = Number(p?.encodedDataLength);
    if (Number.isFinite(announced) && (announced > this.maxBody || this.total + announced > this.maxTotal)) {
      this.skipped += 1;
      return;
    }
    this.reads.push(
      this.session.send('Network.getResponseBody', { requestId: id }).then(
        (answer) => {
          const a = answer as { body?: unknown; base64Encoded?: unknown };
          if (typeof a?.body !== 'string') {
            this.skipped += 1;
            return;
          }
          const asText = a.base64Encoded !== true;
          const body = asText ? new TextEncoder().encode(a.body) : fromBase64(a.body);
          if (body.length > this.maxBody || this.total + body.length > this.maxTotal) {
            this.skipped += 1;
            return;
          }
          this.total += body.length;
          this.done.push({
            url: entry.url,
            method: entry.method,
            requestHeaders: entry.requestHeaders,
            ...(entry.requestBody === undefined ? {} : { requestBody: entry.requestBody }),
            status: response.status,
            statusText: response.statusText,
            responseHeaders: asText ? utf8Headers(response.headers) : response.headers,
            body,
            mime: response.mime,
            date: entry.date,
          });
        },
        () => {
          this.skipped += 1;
        },
      ),
    );
  }

  /**
   * What: Waits for all body reads and stops recording.
   * Why: Called after the capture, so late resources are included.
   * Security/quality: Returns answers in time order.
   */
  async finish(): Promise<Exchange[]> {
    await Promise.allSettled(this.reads);
    await this.session.send('Network.disable').catch(() => undefined);
    return [...this.done].sort((a, b) => a.date.getTime() - b.date.getTime());
  }
}

/**
 * What: SURT form of a URL for the index ("org,example)/path?a=1").
 * Why: Replay tools look answers up by this key; it follows the same rules
 *   as Webrecorder's tools (lower case, no "www", sorted query).
 * Security/quality: Falls back to the plain URL if it cannot be parsed.
 */
export function surt(url: string): string {
  try {
    const parsed = new URL(url.replace(/^(https?:\/\/)www\d*\./iu, '$1').toLowerCase());
    let key = parsed.hostname.split('.').reverse().join(',');
    if (parsed.port !== '') key += `:${parsed.port}`;
    key += `)${parsed.pathname}`;
    if (parsed.search !== '') {
      parsed.searchParams.sort();
      key += `?${parsed.searchParams.toString()}`;
    }
    return key;
  } catch {
    return url;
  }
}

/** 14-digit WARC timestamp (YYYYMMDDhhmmss, UTC). */
function ts14(date: Date): string {
  return date.toISOString().replace(/[-:T]/gu, '').slice(0, 14);
}

/** sha256 digest in the "sha256:hex" form. */
async function digest(data: Uint8Array): Promise<string> {
  return `sha256:${await sha256Hex(data)}`;
}

/** Standard reason phrases for status lines without one (HTTP/2). */
const REASONS: Readonly<Record<number, string>> = { 200: 'OK', 204: 'No Content', 206: 'Partial Content', 301: 'Moved Permanently', 302: 'Found', 303: 'See Other', 304: 'Not Modified', 307: 'Temporary Redirect', 308: 'Permanent Redirect', 404: 'Not Found' };

/**
 * What: Builds one WARC record (uncompressed).
 * Why: Shared by warcinfo, request and response records.
 * Security/quality: Header values are fixed or checked above.
 */
function warcRecord(fields: ReadonlyArray<readonly [string, string]>, block: Uint8Array): Uint8Array {
  const head = ['WARC/1.1', ...fields.map(([k, v]) => `${k}: ${v}`), `Content-Length: ${block.length}`, '', ''].join('\r\n');
  const enc = new TextEncoder();
  return concatBytes([enc.encode(head), block, enc.encode('\r\n\r\n')]);
}

/**
 * What: Writes the HTTP part of a response record.
 * Why: Bodies are decoded, so encoding and length headers are replaced.
 * Security/quality: The protocol line is always HTTP/1.1, as replay tools
 *   expect, whatever the page used on the wire.
 */
function httpResponse(x: Exchange): Uint8Array {
  const lines = [`HTTP/1.1 ${x.status} ${x.statusText || REASONS[x.status] || ''}`.trimEnd()];
  for (const [name, value] of x.responseHeaders) {
    if (/^(content-encoding|transfer-encoding|content-length)$/iu.test(name)) continue;
    lines.push(`${name}: ${value}`);
  }
  lines.push(`Content-Length: ${x.body.length}`, '', '');
  return concatBytes([new TextEncoder().encode(lines.join('\r\n')), x.body]);
}

/**
 * What: Writes the HTTP part of a request record.
 * Why: Replay and later review need to know what was asked for.
 * Security/quality: Sign-in headers were already removed by the recorder
 *   where asked (extension).
 */
function httpRequest(x: Exchange): Uint8Array {
  const url = new URL(x.url);
  const lines = [`${x.method} ${url.pathname}${url.search} HTTP/1.1`];
  if (!x.requestHeaders.some(([n]) => n.toLowerCase() === 'host')) lines.push(`Host: ${url.host}`);
  for (const [name, value] of x.requestHeaders) lines.push(`${name}: ${value}`);
  lines.push('', '');
  return concatBytes([new TextEncoder().encode(lines.join('\r\n')), x.requestBody ?? new Uint8Array(0)]);
}

/** Result of packing the WARC. */
export interface WarcResult {
  readonly warc: Uint8Array;
  readonly cdx: string;
}

/**
 * What: Packs exchanges into a gzip-per-record WARC file and its index.
 * Why: Per-record gzip lets replay tools jump to single records.
 * Security/quality: Record IDs are random UUIDs; digests use SHA-256.
 */
export async function buildWarc(exchanges: readonly Exchange[], info: { readonly software: string; readonly date: Date }): Promise<WarcResult> {
  const parts: Uint8Array[] = [];
  const cdx: string[] = [];
  let offset = 0;
  const add = async (record: Uint8Array): Promise<{ offset: number; length: number }> => {
    const gz = await compress(record, 'gzip');
    parts.push(gz);
    const at = { offset, length: gz.length };
    offset += gz.length;
    return at;
  };
  const warcinfo = new TextEncoder().encode(`software: ${info.software}\r\nformat: WARC File Format 1.1\r\n`);
  await add(warcRecord([['WARC-Type', 'warcinfo'], ['WARC-Record-ID', `<urn:uuid:${randomUUID()}>`], ['WARC-Date', info.date.toISOString()], ['WARC-Filename', 'data.warc.gz'], ['Content-Type', 'application/warc-fields']], warcinfo));
  for (const x of exchanges) {
    const responseId = `<urn:uuid:${randomUUID()}>`;
    const block = httpResponse(x);
    const payloadDigest = await digest(x.body);
    const at = await add(warcRecord([
      ['WARC-Type', 'response'],
      ['WARC-Record-ID', responseId],
      ['WARC-Date', x.date.toISOString()],
      ['WARC-Target-URI', x.url],
      ['WARC-Payload-Digest', payloadDigest],
      ['WARC-Block-Digest', await digest(block)],
      ['Content-Type', 'application/http;msgtype=response'],
    ], block));
    const fields = { url: x.url, mime: x.mime || 'unk', status: String(x.status), digest: payloadDigest, length: String(at.length), offset: String(at.offset), filename: 'data.warc.gz' };
    cdx.push(`${surt(x.url)} ${ts14(x.date)} ${JSON.stringify(fields)}`);
    await add(warcRecord([
      ['WARC-Type', 'request'],
      ['WARC-Record-ID', `<urn:uuid:${randomUUID()}>`],
      ['WARC-Date', x.date.toISOString()],
      ['WARC-Target-URI', x.url],
      ['WARC-Concurrent-To', responseId],
      ['Content-Type', 'application/http;msgtype=request'],
    ], httpRequest(x)));
  }
  cdx.sort();
  return { warc: concatBytes(parts), cdx: cdx.length === 0 ? '' : `${cdx.join('\n')}\n` };
}

/**
 * Signs the text "sha256:<hex>" of datapackage.json for WACZ Signing and
 * Verification 0.1.0, anonymous mode: ECDSA P-384 with SHA-256, signature as
 * raw r||s, both values in standard Base64 (public key as SPKI), the form
 * the Webrecorder tools write and check.
 */
export type WaczSigner = (hash: string) => Promise<{ readonly signature: string; readonly publicKey: string }>;

/** Version of WACZ Signing and Verification that is written. */
export const WACZ_AUTH_VERSION = '0.1.0';

/**
 * What: Builds a WACZ 1.1 package: WARC, index, page list, datapackage.
 * Why: One file that replay tools open directly.
 * Security/quality: The datapackage lists every file with its SHA-256; a
 *   second small file holds the hash of the datapackage itself, so any
 *   change inside the package can be detected. With a signer, that small
 *   file also carries an anonymous signature (WACZ Signing and Verification
 *   0.1.0); the private key never enters this module.
 */
export async function buildWacz(
  exchanges: readonly Exchange[],
  page: { readonly url: string; readonly title: string; readonly date: Date; readonly software: string },
  sign?: WaczSigner,
): Promise<Uint8Array> {
  const { warc, cdx } = await buildWarc(exchanges, { software: page.software, date: page.date });
  const enc = new TextEncoder();
  const pages = enc.encode(
    `${JSON.stringify({ format: 'json-pages-1.0', id: 'pages', title: 'All Pages' })}\n${JSON.stringify({ id: randomUUID(), url: page.url, title: page.title, ts: page.date.toISOString() })}\n`,
  );
  const index = enc.encode(cdx);
  const files = [
    { name: 'data.warc.gz', path: 'archive/data.warc.gz', data: warc, deflate: false },
    { name: 'index.cdx', path: 'indexes/index.cdx', data: index, deflate: true },
    { name: 'pages.jsonl', path: 'pages/pages.jsonl', data: pages, deflate: true },
  ];
  const datapackage = enc.encode(`${JSON.stringify({
    profile: 'data-package',
    wacz_version: '1.1.1',
    title: page.title,
    created: page.date.toISOString(),
    software: page.software,
    mainPageUrl: page.url,
    mainPageDate: page.date.toISOString(),
    resources: await Promise.all(files.map(async (f) => ({ name: f.name, path: f.path, hash: await digest(f.data), bytes: f.data.length }))),
  }, null, 2)}\n`);
  const hash = await digest(datapackage);
  // Optional signature (anonymous mode): "created" must equal the package's
  // own "created", as verifiers compare the two. No other fields are allowed
  // in this mode; the time of the capture is proven by the time-stamp over
  // the capture's manifest, which lists the WACZ with its checksum.
  const signedData =
    sign === undefined
      ? undefined
      : { hash, created: page.date.toISOString(), software: page.software, version: WACZ_AUTH_VERSION, ...(await sign(hash)) };
  const datapackageDigest = enc.encode(`${JSON.stringify({ path: 'datapackage.json', hash, ...(signedData === undefined ? {} : { signedData }) })}\n`);
  return buildZip([
    ...files.map((f) => ({ name: f.path, data: f.data, deflate: f.deflate })),
    { name: 'datapackage.json', data: datapackage, deflate: true },
    { name: 'datapackage-digest.json', data: datapackageDigest, deflate: true },
  ], page.date);
}
