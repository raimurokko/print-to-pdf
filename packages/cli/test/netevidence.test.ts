/**
 * What: Tests for collecting network facts from the browser: the main
 *   frame's redirect chain, the TLS details with the certificate chain, and
 *   the DNS answer.
 * Why: Only the main page's own navigation may count; frames and other
 *   requests must not add steps, and failures must not stop a capture.
 * Security/quality: A fake CDP session replays the events Chrome sends;
 *   a fake resolver stands in for DNS. The certificate is a real one taken
 *   from a time-stamp fixture.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { readTimeStampResponse } from '@print-to-pdf/core';
import { describeCertificate, lookupHost, NetworkWatcher, type DnsLookup } from '../src/netevidence.ts';

const CERT = readTimeStampResponse(new Uint8Array(readFileSync(new URL('./fixtures/sectigo-qualified-probe.tsr', import.meta.url)))).certificates[0] as Uint8Array;
const NOW = new Date('2026-12-13T09:00:00Z');

/** A replayable CDP session (test helper). */
function fakeSession() {
  const handlers = new Map<string, (p: unknown) => void>();
  const sent: string[] = [];
  return {
    sent,
    on(event: string, handler: (p: unknown) => void) {
      handlers.set(event, handler);
    },
    send(method: string): Promise<unknown> {
      sent.push(method);
      if (method === 'Page.getFrameTree') return Promise.resolve({ frameTree: { frame: { id: 'MAIN' } } });
      if (method === 'Network.getCertificate') return Promise.resolve({ tableNames: [Buffer.from(CERT).toString('base64'), 'bm90IGEgY2VydA=='] });
      return Promise.resolve({});
    },
    emit(event: string, params: unknown) {
      handlers.get(event)?.(params);
    },
  };
}

const dnsOk: DnsLookup = {
  resolve4: () => Promise.resolve(['93.184.215.14']),
  resolve6: () => Promise.reject(Object.assign(new Error('no data'), { code: 'ENODATA' })),
  resolveCname: () => Promise.reject(Object.assign(new Error('no data'), { code: 'ENODATA' })),
};

describe('network watcher', () => {
  it('records the main frame\'s redirects and final answer, nothing else', async () => {
    const session = fakeSession();
    const watcher = await NetworkWatcher.start(session);
    assert.ok(session.sent.includes('Network.enable'));
    session.emit('Network.requestWillBeSent', { requestId: 'R1', frameId: 'MAIN', type: 'Document' });
    session.emit('Network.requestWillBeSent', { requestId: 'F1', frameId: 'AD-FRAME', type: 'Document' });
    session.emit('Network.requestWillBeSent', { requestId: 'S1', frameId: 'MAIN', type: 'Script' });
    session.emit('Network.requestWillBeSent', {
      requestId: 'R1', frameId: 'MAIN', type: 'Document',
      redirectResponse: { url: 'https://example.org/', status: 301, protocol: 'h2', remoteIPAddress: '93.184.215.14', remotePort: 443, headers: { Location: 'https://www.example.org/' } },
    });
    session.emit('Network.responseReceived', { requestId: 'F1', response: { url: 'https://ads.example/', status: 200 } });
    session.emit('Network.responseReceived', {
      requestId: 'R1',
      response: {
        url: 'https://www.example.org/', status: 200, protocol: 'h2', remoteIPAddress: '93.184.215.14', remotePort: 443, headers: { Server: 'x' },
        securityDetails: { protocol: 'TLS 1.3', cipher: 'AES_128_GCM', keyExchange: '', keyExchangeGroup: 'X25519', certificateTransparencyCompliance: 'compliant' },
      },
    });
    // A later navigation of the same frame is not part of this capture.
    session.emit('Network.responseReceived', { requestId: 'R1', response: { url: 'https://www.example.org/other', status: 200 } });
    const raw = await watcher.finish(NOW, dnsOk);
    assert.deepEqual(raw?.hops.map((h) => [h.url, h.status]), [['https://example.org/', 301], ['https://www.example.org/', 200]]);
    assert.equal(raw?.tls?.protocol, 'TLS 1.3');
    assert.equal(raw?.tls?.keyExchange, 'X25519');
    assert.equal(raw?.tls?.serverName, 'www.example.org');
    assert.equal(raw?.tls?.certificates.length, 1); // the broken one is skipped
    assert.match(raw?.tls?.certificates[0]?.subject ?? '', /Sectigo Qualified Time Stamping Signer/u);
    assert.match(raw?.tls?.certificates[0]?.pem ?? '', /^-----BEGIN CERTIFICATE-----/u);
    assert.deepEqual(raw?.dns?.a, ['93.184.215.14']);
    assert.equal(raw?.dns?.serverAddressListed, true);
  });

  it('gives nothing if no main document was seen', async () => {
    const watcher = await NetworkWatcher.start(fakeSession());
    assert.equal(await watcher.finish(NOW, dnsOk), undefined);
  });
});

describe('certificates and DNS', () => {
  it('describes a certificate with fingerprint and PEM', () => {
    const c = describeCertificate(CERT);
    assert.match(c?.sha256 ?? '', /^[0-9a-f]{64}$/u);
    assert.equal(describeCertificate(Uint8Array.of(1, 2, 3)), undefined);
  });

  it('notes when DNS names another address, and when every query fails', async () => {
    const other = await lookupHost('www.example.org', '198.51.100.1', NOW, dnsOk);
    assert.equal(other?.serverAddressListed, false);
    const fail = () => Promise.reject(Object.assign(new Error('timeout'), { code: 'ETIMEOUT' }));
    const failed = await lookupHost('www.example.org', undefined, NOW, { resolve4: fail, resolve6: fail, resolveCname: fail });
    assert.match(failed?.problem ?? '', /ETIMEOUT/u);
    assert.equal(failed?.serverAddressListed, undefined);
  });

  it('does not look up IP literals', async () => {
    assert.equal(await lookupHost('93.184.215.14', undefined, NOW, dnsOk), undefined);
    assert.equal(await lookupHost('[2001:db8::1]', undefined, NOW, dnsOk), undefined);
  });
});
