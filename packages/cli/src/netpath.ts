/**
 * What: The network path of a run: either direct, or through one SOCKS5
 *   proxy (for example Tor) for every request the tool makes. Holds a small
 *   SOCKS5 client (RFC 1928), a fetch() that runs over it, the browser
 *   switches for the same proxy and a guard that refuses any other request.
 * Why: People at risk must be able to capture without the page's server,
 *   time-stamp authorities or list hosts seeing their own address. A proxy
 *   for the browser alone is not enough: the TDM files, time-stamps, trusted
 *   lists and filter lists are fetched by Node, and a single direct request
 *   at the time of a capture would reveal the address and link it to the
 *   capture.
 * Security/quality: Names are always resolved by the proxy (address type
 *   "domain name"); this module never looks up a target name itself, so no
 *   DNS query leaves the computer for a target. There is no fallback to a
 *   direct connection: if the proxy fails, the request fails. Only SOCKS5
 *   without log-in is accepted, because the browser cannot log in to a
 *   SOCKS proxy and a password in an address would end up in shell history.
 *   No new dependency: node:net, node:tls and node:http only.
 */
import { connect as netConnect, isIP, type Socket } from 'node:net';
import { request as httpRequest, type IncomingMessage, type RequestOptions } from 'node:http';
import { connect as tlsConnect, type ConnectionOptions } from 'node:tls';
import { Readable } from 'node:stream';

/** A SOCKS5 proxy given with --proxy. */
export interface Proxy {
  readonly host: string;
  readonly port: number;
}

/** Environment variable that sets the proxy. */
export const PROXY_ENV = 'PRINT_TO_PDF_PROXY';

/** Value of capture-log settings and network evidence for this path. */
export const PROXY_VIA = 'socks5-proxy';

/** Time limit for reaching the proxy and for its answers. */
const PROXY_TIMEOUT_MS = 15_000;

/**
 * What: Reads a proxy address such as "socks5://127.0.0.1:9050".
 * Why: Tor listens on 9050 (Tor Browser on 9150); SSH can offer the same
 *   with "ssh -D".
 * Security/quality: Accepts "socks5" and "socks5h" (both mean: the proxy
 *   resolves names, which is the only way this tool uses). Refuses a user
 *   name or password, a path, other schemes and a missing port, so nothing
 *   is silently guessed and no secret lands in the command line.
 */
export function parseProxy(value: string): Proxy | undefined {
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch {
    return undefined;
  }
  if (url.protocol !== 'socks5:' && url.protocol !== 'socks5h:') return undefined;
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '') return undefined;
  if (url.pathname !== '' && url.pathname !== '/') return undefined;
  if (url.port === '' || url.hostname === '') return undefined;
  const host = url.hostname.replace(/^\[|\]$/gu, '');
  return { host, port: Number(url.port) };
}

/** The proxy as an address for messages and the private record. */
export function proxyLabel(proxy: Proxy): string {
  return `socks5://${isIP(proxy.host) === 6 ? `[${proxy.host}]` : proxy.host}:${proxy.port}`;
}

/** Error from the proxy or the way to it; the text is meant for people. */
export class ProxyError extends Error {
  override readonly name = 'ProxyError';
}

/** Reply codes of RFC 1928, section 6. */
const REPLIES: Readonly<Record<number, string>> = {
  1: 'general failure',
  2: 'connection not allowed by the proxy',
  3: 'network unreachable',
  4: 'host unreachable',
  5: 'connection refused',
  6: 'time to live expired',
  7: 'command not supported',
  8: 'address type not supported',
};

/**
 * What: Reads exactly the bytes a step of the SOCKS5 talk needs.
 * Why: TCP may split or join the proxy's answers.
 * Security/quality: Bytes beyond the answer are put back into the socket,
 *   so the first bytes of the target's own answer are never lost. Ends on
 *   close, error or time limit; never waits forever.
 */
function readBytes(socket: Socket, count: number | ((have: Buffer) => number | undefined)): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let have = Buffer.alloc(0);
    const done = (error?: Error, value?: Buffer): void => {
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('close', onClose);
      if (error !== undefined) reject(error);
      else resolve(value as Buffer);
    };
    const onData = (chunk: Buffer): void => {
      have = Buffer.concat([have, chunk]);
      const need = typeof count === 'number' ? count : count(have);
      if (need === undefined || have.length < need) return;
      socket.pause();
      const rest = have.subarray(need);
      done(undefined, have.subarray(0, need));
      if (rest.length > 0) socket.unshift(rest);
    };
    const onError = (error: Error): void => done(new ProxyError(`proxy connection failed (${(error as { code?: string }).code ?? error.message})`));
    const onClose = (): void => done(new ProxyError('proxy closed the connection'));
    socket.on('data', onData);
    socket.on('error', onError);
    socket.on('close', onClose);
    socket.resume();
  });
}

/**
 * What: Opens a TCP connection to the proxy.
 * Why: Every SOCKS5 talk starts with it.
 * Security/quality: Only the proxy's own address is connected to; if it is
 *   a name (for example "localhost"), only that name is looked up locally,
 *   never a target name. Time limit and abort signal end a hanging attempt.
 */
function openToProxy(proxy: Proxy, signal?: AbortSignal): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = netConnect({ host: proxy.host, port: proxy.port });
    const timer = setTimeout(() => fail(new ProxyError('proxy did not answer in time')), PROXY_TIMEOUT_MS);
    const onAbort = (): void => fail(signal?.reason instanceof Error ? signal.reason : new ProxyError('aborted'));
    const fail = (error: Error): void => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      socket.destroy();
      reject(error);
    };
    if (signal?.aborted === true) {
      onAbort();
      return;
    }
    signal?.addEventListener('abort', onAbort, { once: true });
    socket.once('error', (error: Error) => fail(new ProxyError(`proxy not reachable at ${proxyLabel(proxy)} (${(error as { code?: string }).code ?? error.message})`)));
    socket.once('connect', () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      socket.removeAllListeners('error');
      resolve(socket);
    });
  });
}

/**
 * What: The SOCKS5 greeting: offers "no log-in" and checks the answer.
 * Why: Shared by the pre-flight check and every connection.
 * Security/quality: A proxy that wants a log-in, or that does not speak
 *   SOCKS5, is refused with a plain reason.
 */
async function greet(socket: Socket): Promise<void> {
  socket.write(Buffer.from([5, 1, 0]));
  const answer = await readBytes(socket, 2);
  if (answer[0] !== 5) throw new ProxyError('the proxy does not speak SOCKS5');
  if (answer[1] !== 0) throw new ProxyError('the proxy wants a log-in, which is not supported');
}

/**
 * What: Builds the address part of a SOCKS5 CONNECT request.
 * Why: IP literals go as addresses; every name goes as a name.
 * Security/quality: Names are handed to the proxy to resolve (address type
 *   3), which is what keeps target names out of the local DNS. Over-long
 *   names are refused rather than cut.
 */
export function socksAddress(host: string): Buffer {
  const bare = host.replace(/^\[|\]$/gu, '');
  const kind = isIP(bare);
  if (kind === 4) return Buffer.from([1, ...bare.split('.').map(Number)]);
  if (kind === 6) {
    const groups = expandIpv6(bare);
    const out = Buffer.alloc(17);
    out[0] = 4;
    groups.forEach((g, i) => out.writeUInt16BE(g, 1 + i * 2));
    return out;
  }
  const name = Buffer.from(bare, 'utf8');
  if (name.length === 0 || name.length > 255) throw new ProxyError('host name too long for SOCKS5');
  return Buffer.concat([Buffer.from([3, name.length]), name]);
}

/** Expands an IPv6 literal (already checked by isIP) into eight groups. */
function expandIpv6(address: string): number[] {
  let text = address.split('%')[0] as string;
  // An IPv4 tail ("::ffff:1.2.3.4") becomes two groups.
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/u.exec(text);
  if (v4 !== null) {
    const p = (v4[1] as string).split('.').map(Number) as [number, number, number, number];
    text = `${text.slice(0, v4.index)}${((p[0] << 8) | p[1]).toString(16)}:${((p[2] << 8) | p[3]).toString(16)}`;
  }
  const [head, tail] = text.includes('::') ? (text.split('::') as [string, string]) : [text, undefined];
  const left = head === '' ? [] : head.split(':');
  const right = tail === undefined || tail === '' ? [] : tail.split(':');
  const middle = new Array<string>(8 - left.length - right.length).fill('0');
  return [...left, ...(tail === undefined ? [] : middle), ...right].map((g) => parseInt(g, 16));
}

/**
 * What: Reads the proxy's answer to CONNECT and checks it.
 * Why: The answer's length depends on its address type.
 * Security/quality: Any reply other than "succeeded" ends the attempt with
 *   the reason from RFC 1928.
 */
async function readConnectReply(socket: Socket): Promise<void> {
  const reply = await readBytes(socket, (have) => {
    if (have.length < 5) return undefined;
    const type = have[3];
    if (type === 1) return 10;
    if (type === 4) return 22;
    if (type === 3) return 7 + (have[4] as number);
    return 5;
  });
  if (reply[0] !== 5) throw new ProxyError('the proxy does not speak SOCKS5');
  if (reply[1] !== 0) throw new ProxyError(`proxy refused: ${REPLIES[reply[1] as number] ?? `code ${reply[1]}`}`);
}

/**
 * What: Opens a TCP connection to host:port through the proxy.
 * Why: The building block for every request on the proxy path.
 * Security/quality: The name goes to the proxy unresolved (see
 *   socksAddress). On any problem the socket is closed and an error thrown;
 *   nothing is tried directly.
 */
export async function connectViaProxy(proxy: Proxy, host: string, port: number, signal?: AbortSignal): Promise<Socket> {
  const socket = await openToProxy(proxy, signal);
  const timer = setTimeout(() => socket.destroy(new ProxyError('proxy did not answer in time')), PROXY_TIMEOUT_MS);
  const onAbort = (): void => {
    socket.destroy(signal?.reason instanceof Error ? signal.reason : new ProxyError('aborted'));
  };
  signal?.addEventListener('abort', onAbort, { once: true });
  try {
    await greet(socket);
    const portBytes = Buffer.alloc(2);
    portBytes.writeUInt16BE(port);
    socket.write(Buffer.concat([Buffer.from([5, 1, 0]), socksAddress(host), portBytes]));
    await readConnectReply(socket);
    return socket;
  } catch (error) {
    socket.destroy();
    throw signal?.aborted === true && signal.reason instanceof Error ? signal.reason : error;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
  }
}

/**
 * What: Checks before a run that the proxy is there and speaks SOCKS5
 *   without log-in.
 * Why: A run with a proxy must not start at all if the proxy is missing;
 *   otherwise a later step might look like it worked.
 * Security/quality: Only the greeting is sent; no target is named, so the
 *   check reveals nothing about the captures.
 */
export async function checkProxy(proxy: Proxy): Promise<void> {
  const socket = await openToProxy(proxy);
  try {
    await greet(socket);
  } finally {
    socket.destroy();
  }
}

/** Extra TLS settings for one request (client certificate, test roots). */
export type TlsExtras = Pick<ConnectionOptions, 'pfx' | 'passphrase' | 'ca'>;

/**
 * What: Opens a connection for an http or https address through the proxy,
 *   with TLS on top for https.
 * Why: Shared by fetch() and the request with a client certificate.
 * Security/quality: The server name for TLS (SNI and certificate check) is
 *   the target name, exactly as without a proxy; certificates are checked
 *   as usual.
 */
export async function openThroughProxy(proxy: Proxy, url: URL, signal?: AbortSignal, tls: TlsExtras = {}): Promise<Socket> {
  const host = url.hostname.replace(/^\[|\]$/gu, '');
  const secure = url.protocol === 'https:';
  const port = url.port === '' ? (secure ? 443 : 80) : Number(url.port);
  const raw = await connectViaProxy(proxy, host, port, signal);
  if (!secure) {
    // The SOCKS talk left the socket paused; HTTP speaks first, so nothing
    // from the server can arrive (and be lost) before the request is sent.
    raw.resume();
    return raw;
  }
  return new Promise((resolve, reject) => {
    const secured = tlsConnect({ socket: raw, ...(isIP(host) === 0 ? { servername: host } : {}), ALPNProtocols: ['http/1.1'], ...tls });
    secured.once('secureConnect', () => {
      secured.removeAllListeners('error');
      resolve(secured);
    });
    secured.once('error', (error) => {
      raw.destroy();
      reject(error);
    });
  });
}

/** Statuses whose answer has no body (the Response constructor insists). */
const NO_BODY = new Set([101, 103, 204, 205, 304]);

/**
 * What: Sends one HTTP request over a connection through the proxy.
 * Why: Node's fetch() cannot use a SOCKS proxy; node:http can, when it is
 *   given the connection.
 * Security/quality: No agent and no connection reuse, so nothing reaches a
 *   pool that might connect directly later.
 */
function sendOnce(proxy: Proxy, url: URL, method: string, headers: Headers, body: Uint8Array | undefined, signal: AbortSignal | undefined): Promise<IncomingMessage> {
  return new Promise((resolve, reject) => {
    const head: Record<string, string> = {};
    headers.forEach((value, name) => {
      head[name] = value;
    });
    if (body !== undefined) head['content-length'] = String(body.byteLength);
    const req = httpRequest({
      method,
      host: url.hostname.replace(/^\[|\]$/gu, ''),
      ...(url.port === '' ? {} : { port: Number(url.port) }),
      path: `${url.pathname}${url.search}`,
      headers: { host: url.host, connection: 'close', ...head },
      ...(signal === undefined ? {} : { signal }),
      createConnection: (_options: unknown, done: (error: Error | null, socket?: Socket) => void) => {
        openThroughProxy(proxy, url, signal).then(
          (socket) => done(null, socket),
          (error: unknown) => done(error as Error),
        );
        return undefined;
      },
    } as unknown as RequestOptions);
    req.once('response', resolve);
    req.once('error', (error) => reject(signal?.aborted === true && signal.reason instanceof Error ? signal.reason : error));
    req.end(body === undefined ? undefined : Buffer.from(body));
  });
}

/**
 * What: Turns RequestInit's body into bytes.
 * Why: The callers in this tool send nothing or a byte array.
 * Security/quality: Other body kinds are refused instead of being sent in a
 *   way nobody tested.
 */
function bodyBytes(body: RequestInit['body']): Uint8Array | undefined {
  if (body === undefined || body === null) return undefined;
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (typeof body === 'string') return new TextEncoder().encode(body);
  throw new TypeError('unsupported request body on the proxy path');
}

/** Redirects followed with redirect: "follow", as in Node's fetch. */
const MAX_FOLLOW = 5;

/**
 * What: A fetch() that sends every request through the proxy.
 * Why: The existing code calls fetch(); with this one, it takes the proxy
 *   path without each caller knowing about proxies.
 * Security/quality: Supports what the tool uses: GET and POST, byte
 *   bodies, "manual", "error" and "follow" redirects (only to http and
 *   https), abort signals and time limits. Cookies and credentials are
 *   never added. The answer is not unpacked: no accept-encoding is sent,
 *   so servers answer plainly.
 */
export function proxyFetch(proxy: Proxy): typeof fetch {
  return async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    if (input instanceof Request) throw new TypeError('Request objects are not supported on the proxy path');
    let url = new URL(String(input));
    const method = (init.method ?? 'GET').toUpperCase();
    const body = bodyBytes(init.body);
    const headers = new Headers(init.headers);
    const signal = init.signal ?? undefined;
    for (let hop = 0; ; hop += 1) {
      if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new TypeError(`fetch failed: ${url.protocol} not supported`);
      if (signal?.aborted === true) throw signal.reason;
      const res = await sendOnce(proxy, url, method, headers, body, signal);
      const status = res.statusCode ?? 0;
      const location = res.headers.location;
      if (status >= 300 && status < 400 && location !== undefined) {
        if (init.redirect === 'error') {
          res.destroy();
          throw new TypeError('fetch failed: redirect not allowed');
        }
        if (init.redirect !== 'manual') {
          res.destroy();
          if (hop >= MAX_FOLLOW) throw new TypeError('fetch failed: too many redirects');
          url = new URL(location, url);
          continue;
        }
      }
      const out = new Headers();
      for (const [name, value] of Object.entries(res.headers)) {
        if (value === undefined) continue;
        for (const v of Array.isArray(value) ? value : [value]) out.append(name, v);
      }
      const stream = NO_BODY.has(status) || method === 'HEAD' ? null : (Readable.toWeb(res) as ReadableStream<Uint8Array>);
      if (stream === null) res.destroy();
      const response = new Response(stream, { status, statusText: res.statusMessage ?? '', headers: out });
      Object.defineProperty(response, 'url', { value: url.href });
      return response;
    }
  };
}

/** The proxy of the current run, while the proxy path is in place. */
let active: Proxy | undefined;

/**
 * What: The proxy every request of the current run must use, if any.
 * Why: For the few requests that cannot use fetch() (a client certificate
 *   needs node:https), so they take the same path.
 * Security/quality: Read at the moment of the request, so no request can
 *   keep a stale direct path.
 */
export function activeProxy(): Proxy | undefined {
  return active;
}

/**
 * What: Puts the proxy path in place of the global fetch() for one run and
 *   returns a function that restores the old one.
 * Why: Every Node request of the tool (TDM files, time-stamps, trusted
 *   lists, filter lists) uses fetch(); replacing it once routes all of them
 *   and also catches requests added later or made by a library.
 * Security/quality: Loopback addresses go through the proxy as well (as in
 *   the browser), so nothing at all is sent directly while the proxy path
 *   is in place.
 */
export function installProxyFetch(proxy: Proxy): () => void {
  const previous = globalThis.fetch;
  const before = active;
  globalThis.fetch = proxyFetch(proxy);
  active = proxy;
  return () => {
    globalThis.fetch = previous;
    active = before;
  };
}

/**
 * What: Command-line switches that send all of Chrome's traffic through the
 *   proxy and stop it from leaking the user's address.
 * Why: "--proxy-server" alone leaves three leaks: local DNS for names the
 *   browser resolves itself, WebRTC (which finds local and public addresses
 *   over UDP) and QUIC (UDP, which a SOCKS proxy cannot carry).
 * Security/quality:
 *   - "socks5://" makes Chrome hand names to the proxy;
 *   - "<-loopback>" removes Chrome's built-in exception, so even
 *     "localhost" goes through the proxy and pages cannot probe local
 *     services;
 *   - the host-resolver rule maps every name to "not found", so any local
 *     lookup fails instead of leaking (the proxy itself is excluded, as the
 *     rule applies to IP literals too);
 *   - WebRTC may only use the proxy; QUIC is off.
 *   The browser's sandbox and web security stay as they are.
 */
export function chromeProxyArgs(proxy: Proxy): string[] {
  // The rule also catches IP literals, so the proxy is always excluded.
  const exclude = ` , EXCLUDE ${isIP(proxy.host) === 6 ? `[${proxy.host}]` : proxy.host}`;
  return [
    `--proxy-server=${proxyLabel(proxy)}`,
    '--proxy-bypass-list=<-loopback>',
    `--host-resolver-rules=MAP * ~NOTFOUND${exclude}`,
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--disable-quic',
  ];
}
