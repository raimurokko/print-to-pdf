/**
 * What: Tests for the proxy path: reading --proxy, the SOCKS5 client, the
 *   fetch() over it, the browser switches, network facts without own DNS,
 *   and the refusal to run without a reachable proxy.
 * Why: On the proxy path, a single direct request or DNS query would reveal
 *   the user's address and link it to the capture. These tests show that
 *   names reach the proxy unresolved and that nothing goes around it.
 * Security/quality: Everything runs on 127.0.0.1 with a test proxy
 *   (socks-server.ts). Target names end in ".invalid", which no resolver can
 *   ever answer (RFC 6761): a request that works can only have been resolved
 *   by the proxy.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import dns from 'node:dns';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { createServer as createNetServer, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { buildNetworkEvidence } from '@print-to-pdf/core';
import { activeProxy, checkProxy, chromeProxyArgs, installProxyFetch, parseProxy, proxyFetch, proxyLabel, socksAddress } from '../src/netpath.ts';
import { readOptions } from '../src/options.ts';
import { NetworkWatcher, type DnsLookup } from '../src/netevidence.ts';
import { checkTdm } from '../src/tdm.ts';
import { postRequest } from '../src/timestamp.ts';
import { run } from '../src/run.ts';
import { startSocksServer, type TestProxy } from './socks-server.ts';

/** A local HTTP server that counts requests and answers by path. */
async function startWeb(handler: (req: IncomingMessage, res: ServerResponse) => void): Promise<{ port: number; hits: string[]; close(): Promise<void> }> {
  const hits: string[] = [];
  const server = createHttpServer((req, res) => {
    hits.push(`${req.headers.host ?? ''}${req.url ?? ''}`);
    handler(req, res);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { port: (server.address() as AddressInfo).port, hits, close: () => new Promise((resolve) => server.close(() => resolve())) };
}

/** A free local port with nothing listening on it. */
async function closedPort(): Promise<number> {
  const s = createNetServer();
  await new Promise<void>((resolve) => s.listen(0, '127.0.0.1', resolve));
  const port = (s.address() as AddressInfo).port;
  await new Promise<void>((resolve) => s.close(() => resolve()));
  return port;
}

describe('reading --proxy', () => {
  it('accepts socks5 and socks5h with host and port, also IPv6', () => {
    assert.deepEqual(parseProxy('socks5://127.0.0.1:9050'), { host: '127.0.0.1', port: 9050 });
    assert.deepEqual(parseProxy('socks5h://localhost:9150/'), { host: 'localhost', port: 9150 });
    assert.deepEqual(parseProxy('socks5://[::1]:9050'), { host: '::1', port: 9050 });
    assert.equal(proxyLabel({ host: '::1', port: 9050 }), 'socks5://[::1]:9050');
  });
  it('refuses log-in data, other kinds of proxy, missing ports and paths', () => {
    for (const bad of ['socks5://user:pw@127.0.0.1:9050', 'socks5://user@127.0.0.1:9050', 'http://127.0.0.1:8080', 'socks4://127.0.0.1:9050', 'socks5://127.0.0.1', 'socks5://127.0.0.1:9050/x', '127.0.0.1:9050', '']) {
      assert.equal(parseProxy(bad), undefined, bad);
    }
  });
  it('takes the option or the environment; a bad value stops the run', () => {
    assert.deepEqual(readOptions(['x.txt', '--proxy', 'socks5://127.0.0.1:9050'], {}).proxy, { host: '127.0.0.1', port: 9050 });
    assert.deepEqual(readOptions(['x.txt'], { PRINT_TO_PDF_PROXY: 'socks5://127.0.0.1:9150' }).proxy, { host: '127.0.0.1', port: 9150 });
    assert.equal(readOptions(['x.txt'], {}).proxy, undefined);
    assert.throws(() => readOptions(['x.txt', '--proxy', 'http://127.0.0.1:8080'], {}), { name: 'OptionError' });
    assert.throws(() => readOptions(['x.txt'], { PRINT_TO_PDF_PROXY: 'socks5://u:p@127.0.0.1:1' }), { name: 'OptionError' });
  });
  it('allows --direct-time-sync only with a proxy and time sync on', () => {
    assert.equal(readOptions(['x.txt', '--proxy', 'socks5://127.0.0.1:9050', '--direct-time-sync'], {}).directTimeSync, true);
    assert.throws(() => readOptions(['x.txt', '--direct-time-sync'], {}), { name: 'OptionError' });
    assert.throws(() => readOptions(['x.txt', '--proxy', 'socks5://127.0.0.1:9050', '--direct-time-sync', '--no-time-sync'], {}), { name: 'OptionError' });
  });
});

describe('SOCKS5 addresses', () => {
  it('sends names as names (type 3), never resolved', () => {
    assert.deepEqual([...socksAddress('beleg.invalid')], [3, 13, ...Buffer.from('beleg.invalid')]);
  });
  it('sends IP literals as addresses', () => {
    assert.deepEqual([...socksAddress('10.1.2.3')], [1, 10, 1, 2, 3]);
    assert.deepEqual([...socksAddress('[2001:db8::1]')], [4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert.deepEqual([...socksAddress('::ffff:1.2.3.4')].slice(11), [0xff, 0xff, 1, 2, 3, 4]);
  });
  it('refuses names longer than SOCKS5 allows', () => {
    assert.throws(() => socksAddress(`${'a'.repeat(256)}.invalid`), { name: 'ProxyError' });
  });
});

describe('fetch through the proxy', () => {
  let web: Awaited<ReturnType<typeof startWeb>>;
  let proxy: TestProxy;
  before(async () => {
    web = await startWeb((req, res) => {
      if (req.url === '/moved') {
        res.writeHead(301, { location: '/robots.txt' });
        res.end();
        return;
      }
      if (req.url === '/tsr' && req.method === 'POST') {
        let size = 0;
        req.on('data', (c: Buffer) => (size += c.length));
        req.on('end', () => {
          res.writeHead(200, { 'content-type': 'application/timestamp-reply' });
          res.end(Buffer.from(`got ${size}`));
        });
        return;
      }
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('User-agent: GPTBot\nDisallow: /\n');
    });
    proxy = await startSocksServer((host) => (host.endsWith('.invalid') ? { host: '127.0.0.1', port: web.port } : undefined));
  });
  after(async () => {
    await proxy.close();
    await web.close();
  });

  it('hands the name to the proxy and makes no DNS query of its own', async () => {
    // Counts every local name lookup while the request runs.
    const original = dns.lookup;
    let lookups = 0;
    (dns as { lookup: unknown }).lookup = (...args: unknown[]) => {
      lookups += 1;
      return (original as (...a: unknown[]) => unknown)(...args);
    };
    try {
      const f = proxyFetch({ host: '127.0.0.1', port: proxy.port });
      const res = await f('http://ziel.invalid:8080/robots.txt', { headers: { 'user-agent': 'UA' } });
      assert.equal(res.status, 200);
      assert.match(await res.text(), /GPTBot/u);
      assert.equal(res.url, 'http://ziel.invalid:8080/robots.txt');
    } finally {
      (dns as { lookup: unknown }).lookup = original;
    }
    assert.equal(lookups, 0);
    assert.deepEqual(proxy.requests.at(-1), { addressType: 3, host: 'ziel.invalid', port: 8080 });
    assert.equal(web.hits.at(-1), 'ziel.invalid:8080/robots.txt');
  });

  it('keeps redirects manual when asked and follows them otherwise', async () => {
    const f = proxyFetch({ host: '127.0.0.1', port: proxy.port });
    const manual = await f('http://ziel.invalid/moved', { redirect: 'manual' });
    assert.equal(manual.status, 301);
    assert.equal(manual.headers.get('location'), '/robots.txt');
    const followed = await f('http://ziel.invalid/moved');
    assert.equal(followed.status, 200);
    await assert.rejects(f('http://ziel.invalid/moved', { redirect: 'error' }), /redirect/u);
  });

  it('fails without trying directly when the proxy refuses the target', async () => {
    const f = proxyFetch({ host: '127.0.0.1', port: proxy.port });
    await assert.rejects(f('http://elsewhere.example/robots.txt'), /host unreachable/u);
  });

  it('routes the TDM files and time-stamp requests while the path is in place', async () => {
    const before = web.hits.length;
    const restore = installProxyFetch({ host: '127.0.0.1', port: proxy.port });
    try {
      assert.deepEqual(activeProxy(), { host: '127.0.0.1', port: proxy.port });
      const tdm = await checkTdm({ finalUrl: 'http://seite.invalid/artikel', metaRead: false, fetchFiles: true, userAgent: 'UA', checkedAt: '2026-12-14T10:00:00+01:00' });
      assert.equal(tdm.status, 'reserved');
      const answer = await postRequest('http://tsa.invalid/tsr', new Uint8Array(42), 5_000);
      assert.equal(new TextDecoder().decode(answer), 'got 42');
    } finally {
      restore();
    }
    assert.equal(activeProxy(), undefined);
    const hosts = web.hits.slice(before).map((h) => h.split('/')[0]);
    assert.deepEqual([...new Set(hosts)].sort(), ['seite.invalid', 'tsa.invalid']);
    assert.ok(proxy.requests.filter((r) => r.host === 'seite.invalid').every((r) => r.addressType === 3));
  });

  it('checks the proxy before a run: a closed port or a server that is no SOCKS5 proxy is refused', async () => {
    await checkProxy({ host: '127.0.0.1', port: proxy.port });
    await assert.rejects(checkProxy({ host: '127.0.0.1', port: await closedPort() }), { name: 'ProxyError' });
    await assert.rejects(checkProxy({ host: '127.0.0.1', port: web.port }), { name: 'ProxyError' });
  });
});

describe('https and client certificates through the proxy', () => {
  it('checks the server certificate for the target name and presents the client certificate', async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'ptp-proxy-tls-'));
    const ssl = (...args: string[]): void => {
      execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
    };
    try {
      try {
        ssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=Test CA');
      } catch {
        t.skip('openssl is not available');
        return;
      }
      writeFileSync(join(dir, 'server.ext'), 'subjectAltName=DNS:tsa.invalid\n');
      ssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'server.key', '-out', 'server.csr', '-subj', '/CN=tsa.invalid');
      ssl('x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'server.pem', '-days', '2', '-extfile', 'server.ext');
      ssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'client.key', '-out', 'client.csr', '-subj', '/CN=Client');
      ssl('x509', '-req', '-in', 'client.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'client.pem', '-days', '2');
      ssl('pkcs12', '-export', '-inkey', 'client.key', '-in', 'client.pem', '-out', 'client.p12', '-passout', 'pass:test');
      const ca = readFileSync(join(dir, 'ca.pem'), 'utf8');
      let clientSeen = '';
      const server = createHttpsServer({ key: readFileSync(join(dir, 'server.key')), cert: readFileSync(join(dir, 'server.pem')), ca, requestCert: true, rejectUnauthorized: true }, (req, res) => {
        clientSeen = (req.socket as unknown as { getPeerCertificate(): { subject?: { CN?: string } } }).getPeerCertificate().subject?.CN ?? '';
        req.resume();
        req.on('end', () => {
          res.writeHead(200, { 'content-type': 'application/timestamp-reply' });
          res.end('ok');
        });
      });
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const port = (server.address() as AddressInfo).port;
      const proxy = await startSocksServer((host) => (host === 'tsa.invalid' ? { host: '127.0.0.1', port } : undefined));
      const restore = installProxyFetch({ host: '127.0.0.1', port: proxy.port });
      try {
        const answer = await postRequest(`https://tsa.invalid:${port}/`, new Uint8Array(8), 5_000, { kind: 'p12', pfx: new Uint8Array(readFileSync(join(dir, 'client.p12'))), passphrase: 'test', secret: 'test' }, ca);
        assert.equal(new TextDecoder().decode(answer), 'ok');
        assert.equal(clientSeen, 'Client');
        assert.deepEqual(proxy.requests.map((r) => [r.addressType, r.host]), [[3, 'tsa.invalid']]);
      } finally {
        restore();
        await proxy.close();
        server.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('browser switches for the proxy', () => {
  it('sends everything through the proxy and closes local DNS, WebRTC and QUIC', () => {
    const args = chromeProxyArgs({ host: '127.0.0.1', port: 9050 });
    assert.ok(args.includes('--proxy-server=socks5://127.0.0.1:9050'));
    assert.ok(args.includes('--proxy-bypass-list=<-loopback>'));
    assert.ok(args.includes('--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1'));
    assert.ok(args.includes('--force-webrtc-ip-handling-policy=disable_non_proxied_udp'));
    assert.ok(args.includes('--disable-quic'));
    // The proxy stays reachable (by name or address); every other name does not.
    assert.ok(chromeProxyArgs({ host: 'tor', port: 9050 }).includes('--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE tor'));
    assert.ok(chromeProxyArgs({ host: '::1', port: 9050 }).includes('--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE [::1]'));
  });
});

describe('network facts through a proxy', () => {
  it('asks no DNS, leaves out the proxy\'s address and notes the path', async () => {
    const handlers = new Map<string, (p: unknown) => void>();
    const session = {
      on: (e: string, h: (p: unknown) => void) => handlers.set(e, h),
      send: (method: string) => Promise.resolve(method === 'Page.getFrameTree' ? { frameTree: { frame: { id: 'MAIN' } } } : {}),
    };
    const watcher = await NetworkWatcher.start(session);
    handlers.get('Network.requestWillBeSent')?.({ requestId: 'R1', frameId: 'MAIN', type: 'Document' });
    handlers.get('Network.responseReceived')?.({ requestId: 'R1', response: { url: 'http://beleg.invalid/', status: 200, remoteIPAddress: '127.0.0.1', remotePort: 9050, headers: {} } });
    let asked = 0;
    const spy: DnsLookup = {
      resolve4: () => ((asked += 1), Promise.resolve([])),
      resolve6: () => ((asked += 1), Promise.resolve([])),
      resolveCname: () => ((asked += 1), Promise.resolve([])),
    };
    const raw = await watcher.finish(new Date('2026-12-14T10:00:00Z'), spy, true);
    assert.equal(asked, 0);
    assert.equal(raw?.dns, undefined);
    assert.equal(raw?.hops[0]?.remoteAddress, undefined);
    assert.equal(raw?.hops[0]?.remotePort, undefined);
    const evidence = buildNetworkEvidence(raw as NonNullable<typeof raw>);
    assert.equal(evidence.via, 'socks5-proxy');
    assert.equal(evidence.viaPrivateAddress, undefined);
  });
});

describe('a run without a reachable proxy', () => {
  it('stops before anything is fetched, started or written', async () => {
    const web = await startWeb((_req, res) => res.end('page'));
    const dir = mkdtempSync(join(tmpdir(), 'ptp-proxy-run-'));
    const out = join(dir, 'out');
    const links = join(dir, 'links.txt');
    writeFileSync(links, `http://127.0.0.1:${web.port}/page\nhttp://beleg.invalid/page\n`);
    const lines: string[] = [];
    const io = { out: (t: string) => lines.push(t), err: (t: string) => lines.push(t) };
    const fetchBefore = globalThis.fetch;
    try {
      // Time sync, time-stamps, ad lists and the TDM check stay on: none of
      // them may be reached when the proxy is missing.
      const code = await run([links, '--out', out, '--lang', 'en', '--pdfa-check', 'off', '--proxy', `socks5://127.0.0.1:${await closedPort()}`], {}, io);
      assert.equal(code, 2, lines.join('\n'));
      assert.match(lines.join('\n'), /does not answer.*\nNothing was fetched/su);
      assert.deepEqual(web.hits, []);
      assert.equal(existsSync(out), false);
      // The global fetch is given back unchanged after the run.
      assert.equal(globalThis.fetch, fetchBefore);
      assert.equal(activeProxy(), undefined);
    } finally {
      await web.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
