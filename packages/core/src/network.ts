/**
 * What: The network facts of a capture – redirect chain, server address,
 *   response headers, TLS connection with certificate chain, and a DNS
 *   answer – and the rules that remove personal or internal data from them.
 * Why: A court or expert asks not only "what did the page say" but also
 *   "which server sent it, over which connection". These facts answer that,
 *   and they are part of the time-stamped record.
 * Security/quality: Everything here comes from the network and is
 *   untrusted. Cookies keep only their names; headers that carry a client
 *   address are blanked and IP addresses in other header values replaced;
 *   addresses get the same secret and client-address removal as the final
 *   URL; server addresses from private ranges (a proxy or an internal
 *   network) are not written. Sizes are capped. Request headers are never
 *   part of this. Pure functions, no network access.
 */
import { REDACTED_ADDRESS } from './clientaddress.ts';
import { redactUrlSecrets } from './webarchive.ts';

/** Written instead of a server address from a private range. */
export const REDACTED_PRIVATE = 'REDACTED-PRIVATE';

/** One step of the main page's load: a redirect or the final answer. */
export interface NetworkHop {
  readonly url: string;
  readonly status: number;
  /** "h2", "http/1.1", "h3" … as the browser reports it. */
  readonly protocol?: string;
  /** Server address the browser used, or REDACTED-PRIVATE. */
  readonly remoteAddress?: string;
  readonly remotePort?: number;
  /** Response headers, names in lower case, after redaction. */
  readonly headers: Readonly<Record<string, string>>;
  /**
   * True if the browser made this step itself without asking a server (for
   * example the switch to https for a site on its HSTS list).
   */
  readonly browserInternal?: true;
}

/** One certificate as the server sent it. */
export interface TlsCertificate {
  readonly subject: string;
  readonly issuer: string;
  readonly serialNumber: string;
  readonly validFrom: string;
  readonly validTo: string;
  readonly sha256: string;
  readonly pem: string;
}

/** The TLS connection of the final answer. */
export interface TlsInfo {
  readonly protocol: string;
  readonly cipher?: string;
  readonly keyExchange?: string;
  readonly serverName?: string;
  /** Certificate Transparency compliance as the browser judged it. */
  readonly certificateTransparency?: string;
  /** Leaf first, as sent by the server. */
  readonly certificates: readonly TlsCertificate[];
}

/** A DNS answer for the final host, from the system resolver. */
export interface DnsInfo {
  readonly host: string;
  readonly queriedAt: string;
  readonly a: readonly string[];
  readonly aaaa: readonly string[];
  readonly cname: readonly string[];
  /** True if the address the browser used is among the answers. */
  readonly serverAddressListed?: boolean;
  readonly problem?: string;
}

/** The network part of the evidence record. */
export interface NetworkEvidence {
  /** Requested address first, final answer last. */
  readonly hops: readonly NetworkHop[];
  readonly tls?: TlsInfo;
  readonly dns?: DnsInfo;
  /** True if a server address was from a private range (proxy, intranet). */
  readonly viaPrivateAddress?: true;
  /**
   * Set when the page was loaded through a proxy chosen by the user: the
   * server saw the proxy's address and location, not the user's, so the
   * page may differ from what others see (region, bot checks). Server
   * address and own DNS query are then left out.
   */
  readonly via?: 'socks5-proxy';
  /** Number of values removed or replaced by the rules above. */
  readonly redactions: number;
}

/** Raw facts as collected by the browser side, before redaction. */
export interface RawNetwork {
  readonly hops: ReadonlyArray<{
    readonly url: string;
    readonly status: number;
    readonly protocol?: string;
    readonly remoteAddress?: string;
    readonly remotePort?: number;
    readonly headers: Readonly<Record<string, string>>;
  }>;
  readonly tls?: TlsInfo;
  readonly dns?: DnsInfo;
  readonly via?: 'socks5-proxy';
}

const MAX_HEADERS = 150;
const MAX_HEADER_VALUE = 2000;
const MAX_HOPS = 30;
/** Headers that carry the address of the client (the user) when echoed. */
const CLIENT_ADDRESS_HEADER = /^(x-forwarded-for|x-real-ip|x-client-ip|x-originating-ip|x-remote-ip|x-remote-addr|x-cluster-client-ip|cf-connecting-ip|true-client-ip|fastly-client-ip|forwarded|client-ip|x-your-ip|x-visitor-ip)$/u;
const IPV4_ANY = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])/gu;
const IPV6_ANY = /(?<![0-9a-f:])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4}:?){0,6}[0-9a-f]{0,4})(?![0-9a-f:])/giu;

/**
 * What: Tells whether an IP address is from a private or special range.
 * Why: Such an address is not the web server but a proxy, a filter or an
 *   internal network; it says something about the user's surroundings.
 * Security/quality: Covers RFC 1918, loopback, link-local, CGNAT (RFC
 *   6598), unique local IPv6 (fc00::/7), IPv4-mapped forms and unspecified
 *   addresses; anything unparseable counts as private (not written).
 */
export function isPrivateAddress(ip: string): boolean {
  const address = ip.replace(/^\[|\]$/gu, '').toLowerCase();
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/u.exec(address)?.[1];
  const v4 = mapped ?? (/^\d+\.\d+\.\d+\.\d+$/u.test(address) ? address : undefined);
  if (v4 !== undefined) {
    const [a, b] = v4.split('.').map(Number) as [number, number];
    return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }
  if (!address.includes(':')) return true;
  return address === '::1' || address === '::' || /^f[cd]/u.test(address) || /^fe[89ab]/u.test(address);
}

/**
 * What: Removes personal or internal data from response headers.
 * Why: See the module comment; the headers stay useful (server, dates,
 *   caching, security policies) without saying anything about the user.
 * Security/quality: Cookie values go, names stay; client-address headers
 *   are blanked whole; IP addresses elsewhere become REDACTED-IP. Names are
 *   lower-cased, sorted, and both count and length are capped.
 */
export function redactResponseHeaders(headers: Readonly<Record<string, string>>): { headers: Record<string, string>; redactions: number } {
  let redactions = 0;
  const out: Record<string, string> = {};
  const names = Object.keys(headers).map((n) => [n, n.toLowerCase()] as const).sort((x, y) => (x[1] < y[1] ? -1 : x[1] > y[1] ? 1 : 0));
  for (const [original, name] of names.slice(0, MAX_HEADERS)) {
    let value = String(headers[original] ?? '');
    if (name === 'set-cookie' || name === 'set-cookie2') {
      const cookies = value.split('\n').map((line) => line.split('=')[0]?.trim() ?? '').filter((n) => n !== '');
      value = cookies.map((n) => `${n}=[redacted]`).join('\n');
      redactions += cookies.length;
    } else if (CLIENT_ADDRESS_HEADER.test(name)) {
      value = REDACTED_ADDRESS;
      redactions += 1;
    } else {
      const count = (): string => {
        redactions += 1;
        return REDACTED_ADDRESS;
      };
      value = value.replace(IPV4_ANY, count).replace(IPV6_ANY, count);
    }
    if (value.length > MAX_HEADER_VALUE) value = `${value.slice(0, MAX_HEADER_VALUE)}…`;
    out[name] = value;
  }
  if (names.length > MAX_HEADERS) redactions += names.length - MAX_HEADERS;
  return { headers: out, redactions };
}

/**
 * What: Builds the network part of the record from the raw facts.
 * Why: One place applies all rules, for the command line and (later) the
 *   extension alike.
 * Security/quality: Addresses get the same treatment as the final URL;
 *   private server addresses and private DNS answers are replaced; the
 *   number of steps is capped.
 */
export function buildNetworkEvidence(raw: RawNetwork): NetworkEvidence {
  let redactions = 0;
  let viaPrivate = false;
  const hops: NetworkHop[] = raw.hops.slice(0, MAX_HOPS).map((hop) => {
    const url = redactUrlSecrets(hop.url);
    if (url.changed) redactions += 1;
    const headers = redactResponseHeaders(hop.headers);
    redactions += headers.redactions;
    let remoteAddress = hop.remoteAddress;
    if (remoteAddress !== undefined && remoteAddress !== '' && isPrivateAddress(remoteAddress)) {
      remoteAddress = REDACTED_PRIVATE;
      viaPrivate = true;
      redactions += 1;
    }
    return {
      url: url.url,
      status: hop.status,
      ...(hop.protocol === undefined || hop.protocol === '' ? {} : { protocol: hop.protocol }),
      ...(remoteAddress === undefined || remoteAddress === '' ? {} : { remoteAddress }),
      ...(hop.remotePort === undefined || remoteAddress === REDACTED_PRIVATE ? {} : { remotePort: hop.remotePort }),
      headers: headers.headers,
      ...('non-authoritative-reason' in headers.headers && (remoteAddress === undefined || remoteAddress === '') ? { browserInternal: true as const } : {}),
    };
  });
  let dns = raw.dns;
  if (dns !== undefined) {
    const clean = (list: readonly string[]): string[] =>
      list.map((ip) => {
        if (!isPrivateAddress(ip)) return ip;
        redactions += 1;
        viaPrivate = true;
        return REDACTED_PRIVATE;
      });
    dns = { ...dns, a: clean(dns.a), aaaa: clean(dns.aaaa) };
  }
  return {
    hops,
    ...(raw.tls === undefined ? {} : { tls: raw.tls }),
    ...(dns === undefined ? {} : { dns }),
    ...(viaPrivate ? { viaPrivateAddress: true as const } : {}),
    ...(raw.via === undefined ? {} : { via: raw.via }),
    redactions,
  };
}
