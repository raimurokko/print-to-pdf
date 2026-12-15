/**
 * What: Collects the network facts of the main page while the headless
 *   browser loads it: each redirect and the final answer (status, protocol,
 *   server address, response headers), the TLS connection with the
 *   certificate chain as the server sent it, and a DNS answer for the final
 *   host from the system resolver.
 * Why: These facts show which server answered and over which connection;
 *   see the network part of the evidence record (core/network.ts), which
 *   also removes personal and internal data.
 * Security/quality: Only events of the main frame's navigation are used,
 *   so sub-resources and frames cannot add hops. Nothing is sent to new
 *   destinations: the certificate comes from the browser's own connection,
 *   DNS asks the system resolver about the printed page's host only, with a
 *   short time limit. Request headers are never read.
 */
import { X509Certificate } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { isIP } from 'node:net';
import { PROXY_VIA } from './netpath.ts';
import { formatIsoWithOffset, localOffsetMinutes, type DnsInfo, type RawNetwork, type TlsCertificate, type TlsInfo } from '@print-to-pdf/core';
import type { EventSession } from './warc.ts';

/** The parts of a CDP Network.Response that are used. */
interface CdpResponse {
  url?: string;
  status?: number;
  headers?: Record<string, unknown>;
  protocol?: string;
  remoteIPAddress?: string;
  remotePort?: number;
  securityDetails?: {
    protocol?: string;
    cipher?: string;
    keyExchange?: string;
    keyExchangeGroup?: string;
    certificateTransparencyCompliance?: string;
  };
}

/** Raw hop as read from the browser. */
type Hop = RawNetwork['hops'][number];

/**
 * What: Turns a CDP response into a raw hop.
 * Why: Redirect answers and the final answer have the same shape.
 * Security/quality: Header values are turned into strings; nothing else is
 *   interpreted here (redaction happens in core).
 */
function hopOf(response: CdpResponse): Hop {
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(response.headers ?? {})) headers[name] = String(value);
  return {
    url: String(response.url ?? ''),
    status: Number(response.status ?? 0),
    headers,
    ...(response.protocol === undefined ? {} : { protocol: response.protocol }),
    ...(response.remoteIPAddress === undefined ? {} : { remoteAddress: response.remoteIPAddress }),
    ...(response.remotePort === undefined ? {} : { remotePort: response.remotePort }),
  };
}

/**
 * What: Describes one DER certificate.
 * Why: Subject, issuer, validity and fingerprint make the chain readable;
 *   the PEM lets anyone check it again.
 * Security/quality: Unreadable certificates are skipped, not guessed.
 */
export function describeCertificate(der: Uint8Array): TlsCertificate | undefined {
  try {
    const cert = new X509Certificate(der);
    return {
      subject: cert.subject.replace(/\n/gu, ', '),
      issuer: cert.issuer.replace(/\n/gu, ', '),
      serialNumber: cert.serialNumber.toLowerCase(),
      validFrom: new Date(cert.validFrom).toISOString(),
      validTo: new Date(cert.validTo).toISOString(),
      sha256: cert.fingerprint256.replace(/:/gu, '').toLowerCase(),
      pem: cert.toString(),
    };
  } catch {
    return undefined;
  }
}

/** Resolves names; replaceable in tests. */
export interface DnsLookup {
  resolve4(host: string): Promise<string[]>;
  resolve6(host: string): Promise<string[]>;
  resolveCname(host: string): Promise<string[]>;
}

/**
 * What: Asks the system resolver for A, AAAA and CNAME of a host.
 * Why: Shows which addresses the name pointed to at capture time, and
 *   whether the server the browser used was one of them.
 * Security/quality: Three seconds, one try; "no such record" is an empty
 *   list; if every query fails, the reason is noted instead. IP literals
 *   are not looked up.
 */
export async function lookupHost(host: string, serverAddress: string | undefined, now: Date, dns: DnsLookup = new Resolver({ timeout: 3000, tries: 1 })): Promise<DnsInfo | undefined> {
  if (host === '' || isIP(host.replace(/^\[|\]$/gu, '')) !== 0) return undefined;
  const settle = async (query: Promise<string[]>): Promise<{ list: string[]; error?: string }> => {
    try {
      return { list: await query };
    } catch (error) {
      const code = (error as { code?: string }).code ?? '';
      return code === 'ENODATA' || code === 'ENOTFOUND' ? { list: [] } : { list: [], error: code || (error as Error).message };
    }
  };
  const [a, aaaa, cname] = await Promise.all([settle(dns.resolve4(host)), settle(dns.resolve6(host)), settle(dns.resolveCname(host))]);
  const failed = [a, aaaa, cname].every((r) => r.error !== undefined);
  const listed = serverAddress === undefined || serverAddress === '' ? undefined : [...a.list, ...aaaa.list].some((ip) => sameAddress(ip, serverAddress));
  return {
    host,
    queriedAt: formatIsoWithOffset(now, localOffsetMinutes(now)),
    a: a.list,
    aaaa: aaaa.list,
    cname: cname.list,
    ...(listed === undefined ? {} : { serverAddressListed: listed }),
    ...(failed ? { problem: `DNS query failed (${a.error ?? ''})` } : {}),
  };
}

/** Compares two IP addresses, ignoring brackets and case. */
function sameAddress(a: string, b: string): boolean {
  const norm = (x: string): string => x.replace(/^\[|\]$/gu, '').toLowerCase();
  return norm(a) === norm(b);
}

/**
 * What: Watches the main frame's navigation on a CDP session.
 * Why: The browser knows the redirects, the server address and the TLS
 *   details; reading them while loading is the only reliable way.
 * Security/quality: The main frame is fixed before navigation; only its
 *   first document request (and its redirects) counts.
 */
export class NetworkWatcher {
  private readonly session: EventSession;
  private readonly mainFrame: string;
  private mainRequest: string | undefined;
  private readonly hops: Hop[] = [];
  private tls: CdpResponse['securityDetails'] | undefined;
  private finalUrl = '';

  private constructor(session: EventSession, mainFrame: string) {
    this.session = session;
    this.mainFrame = mainFrame;
  }

  /** Starts watching; call before the page is opened. */
  static async start(session: EventSession): Promise<NetworkWatcher> {
    const tree = (await session.send('Page.getFrameTree')) as { frameTree?: { frame?: { id?: string } } };
    const watcher = new NetworkWatcher(session, String(tree.frameTree?.frame?.id ?? ''));
    session.on('Network.requestWillBeSent', (p: { requestId?: string; frameId?: string; type?: string; redirectResponse?: CdpResponse }) => {
      if (p.frameId !== watcher.mainFrame || p.type !== 'Document') return;
      if (watcher.mainRequest === undefined) watcher.mainRequest = p.requestId;
      if (p.requestId === watcher.mainRequest && p.redirectResponse !== undefined) watcher.hops.push(hopOf(p.redirectResponse));
    });
    session.on('Network.responseReceived', (p: { requestId?: string; response?: CdpResponse }) => {
      if (p.requestId !== watcher.mainRequest || p.response === undefined || watcher.finalUrl !== '') return;
      watcher.hops.push(hopOf(p.response));
      watcher.finalUrl = String(p.response.url ?? '');
      watcher.tls = p.response.securityDetails;
    });
    await session.send('Network.enable');
    return watcher;
  }

  /**
   * What: Returns the collected facts, with the certificate chain and DNS.
   * Why: Called once the page has been captured.
   * Security/quality: The chain is asked for the final answer's origin
   *   only; failures leave the part out rather than stopping the capture.
   *   Through a proxy, the tool does not ask DNS itself (that query would
   *   leave the computer outside the proxy and name the page's host), and
   *   the address the browser reports is the proxy's, not the server's, so
   *   it is left out and the path is noted instead.
   */
  async finish(now: Date, dns?: DnsLookup, viaProxy = false): Promise<RawNetwork | undefined> {
    if (this.hops.length === 0) return undefined;
    let tls: TlsInfo | undefined;
    let host = '';
    try {
      host = new URL(this.finalUrl).hostname;
    } catch {
      host = '';
    }
    if (this.tls !== undefined && this.finalUrl.startsWith('https:')) {
      let certificates: TlsCertificate[] = [];
      try {
        const answer = (await this.session.send('Network.getCertificate', { origin: new URL(this.finalUrl).origin })) as { tableNames?: string[] };
        certificates = (answer.tableNames ?? []).map((b64) => describeCertificate(Buffer.from(b64, 'base64'))).filter((c): c is TlsCertificate => c !== undefined);
      } catch {
        certificates = [];
      }
      const group = this.tls.keyExchangeGroup;
      const exchange = [this.tls.keyExchange, group].filter((x) => x !== undefined && x !== '').join(' ');
      tls = {
        protocol: String(this.tls.protocol ?? ''),
        ...(this.tls.cipher === undefined ? {} : { cipher: this.tls.cipher }),
        ...(exchange === '' ? {} : { keyExchange: exchange }),
        ...(host === '' ? {} : { serverName: host }),
        ...(this.tls.certificateTransparencyCompliance === undefined ? {} : { certificateTransparency: this.tls.certificateTransparencyCompliance }),
        certificates,
      };
    }
    if (viaProxy) {
      const hops = this.hops.map(({ remoteAddress: _a, remotePort: _p, ...rest }) => rest);
      return { hops, ...(tls === undefined ? {} : { tls }), via: PROXY_VIA };
    }
    const last = this.hops[this.hops.length - 1];
    const dnsInfo = await lookupHost(host, last?.remoteAddress, now, dns).catch(() => undefined);
    return { hops: this.hops, ...(tls === undefined ? {} : { tls }), ...(dnsInfo === undefined ? {} : { dns: dnsInfo }) };
  }
}
