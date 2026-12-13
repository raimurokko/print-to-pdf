/**
 * What: Tests for the network part of the record: private address ranges,
 *   header redaction, the redirect chain and the published schema.
 * Why: These facts end up in time-stamped evidence; nothing about the user
 *   or their network may slip through, and the evidence value must stay.
 * Security/quality: Covers cookies, echoed client addresses, IPs in other
 *   headers, secrets and client addresses in redirect addresses, proxies,
 *   private DNS answers and size caps.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { buildEvidenceRecord } from '../src/evidence.ts';
import { buildNetworkEvidence, isPrivateAddress, REDACTED_PRIVATE, redactResponseHeaders } from '../src/network.ts';
import { checkSchema } from './schema-check.ts';

const SCHEMA = JSON.parse(readFileSync(new URL('../../../schema/evidence-v2.schema.json', import.meta.url), 'utf8')) as Record<string, unknown>;

describe('private address ranges', () => {
  it('knows the private and special ranges', () => {
    for (const ip of ['10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '127.0.0.1', '169.254.1.1', '100.64.0.1', '0.0.0.0', '::1', '::', 'fd00::1', 'fe80::1', '::ffff:192.168.0.1', '[::1]', 'nonsense']) {
      assert.equal(isPrivateAddress(ip), true, ip);
    }
  });

  it('treats public addresses as public', () => {
    for (const ip of ['193.99.144.85', '172.32.0.1', '100.128.0.1', '8.8.8.8', '2a02:2e0:3fe:1001:7777:772e:2:85', '::ffff:8.8.8.8']) {
      assert.equal(isPrivateAddress(ip), false, ip);
    }
  });
});

describe('response header redaction', () => {
  it('keeps cookie names, drops their values', () => {
    const { headers, redactions } = redactResponseHeaders({ 'Set-Cookie': 'sid=abc123; Path=/\ntrack=xyz; Secure' });
    assert.equal(headers['set-cookie'], 'sid=[redacted]\ntrack=[redacted]');
    assert.equal(redactions, 2);
  });

  it('blanks headers that echo the client address and replaces IPs elsewhere', () => {
    const { headers, redactions } = redactResponseHeaders({
      'X-Forwarded-For': '203.0.113.7, 10.0.0.1',
      'CF-Connecting-IP': '203.0.113.7',
      Via: '1.1 198.51.100.4 (proxy)',
      'X-Debug': 'client 2001:db8::7 seen',
      Server: 'nginx',
      Date: 'Sun, 13 Dec 2026 10:00:00 GMT',
    });
    assert.equal(headers['x-forwarded-for'], 'REDACTED-IP');
    assert.equal(headers['cf-connecting-ip'], 'REDACTED-IP');
    assert.equal(headers['via'], '1.1 REDACTED-IP (proxy)');
    assert.equal(headers['x-debug'], 'client REDACTED-IP seen');
    assert.equal(headers['server'], 'nginx');
    assert.equal(headers['date'], 'Sun, 13 Dec 2026 10:00:00 GMT');
    assert.equal(redactions, 4);
    assert.ok(!JSON.stringify(headers).includes('203.0.113.7'));
  });

  it('sorts names, lower-cases them and caps count and length', () => {
    const many: Record<string, string> = {};
    for (let i = 0; i < 200; i += 1) many[`X-H${String(i).padStart(3, '0')}`] = 'v';
    many['X-Long'] = 'a'.repeat(5000);
    const { headers } = redactResponseHeaders(many);
    assert.equal(Object.keys(headers).length, 150);
    assert.equal(Object.keys(headers)[0], 'x-h000');
    const long = redactResponseHeaders({ 'X-Long': 'a'.repeat(5000) }).headers['x-long'] ?? '';
    assert.equal(long.length, 2001);
  });
});

describe('network evidence', () => {
  const raw = {
    hops: [
      { url: 'http://example.org/', status: 307, headers: { 'Non-Authoritative-Reason': 'HSTS', Location: 'https://example.org/' } },
      { url: 'https://example.org/?token=secret&ip=203.0.113.7', status: 302, protocol: 'h2', remoteAddress: '93.184.215.14', remotePort: 443, headers: { location: 'https://www.example.org/' } },
      { url: 'https://www.example.org/#frag', status: 200, protocol: 'h2', remoteAddress: '10.0.0.8', remotePort: 3128, headers: { 'set-cookie': 'a=b' } },
    ],
    dns: { host: 'www.example.org', queriedAt: '2026-12-13T10:00:00+01:00', a: ['93.184.215.14', '192.168.0.2'], aaaa: [], cname: [] },
  };

  it('removes secrets and client addresses from redirect addresses', () => {
    const n = buildNetworkEvidence(raw);
    const text = JSON.stringify(n);
    assert.ok(!text.includes('secret'));
    assert.ok(!text.includes('203.0.113.7'));
    assert.ok(!text.includes('#frag'));
  });

  it('marks browser-internal steps and hides private server addresses (proxy)', () => {
    const n = buildNetworkEvidence(raw);
    assert.equal(n.hops[0]?.browserInternal, true);
    assert.equal(n.hops[1]?.remoteAddress, '93.184.215.14');
    assert.equal(n.hops[1]?.remotePort, 443);
    assert.equal(n.hops[2]?.remoteAddress, REDACTED_PRIVATE);
    assert.equal(n.hops[2]?.remotePort, undefined);
    assert.deepEqual(n.dns?.a, ['93.184.215.14', REDACTED_PRIVATE]);
    assert.equal(n.viaPrivateAddress, true);
    assert.ok(n.redactions >= 5);
    assert.ok(!JSON.stringify(n).includes('10.0.0.8'));
  });

  it('fits the published schema inside a record', () => {
    const tls = {
      protocol: 'TLS 1.3',
      cipher: 'AES_128_GCM',
      keyExchange: 'X25519',
      serverName: 'www.example.org',
      certificateTransparency: 'compliant',
      certificates: [{ subject: 'CN=www.example.org', issuer: 'CN=CA', serialNumber: '01', validFrom: '2026-01-01T00:00:00.000Z', validTo: '2027-01-01T00:00:00.000Z', sha256: 'a'.repeat(64), pem: '-----BEGIN CERTIFICATE-----\n…' }],
    };
    const record = buildEvidenceRecord({
      id: '2026-12-13_100000_a__ptp',
      url: 'https://example.org/',
      retrievedAt: new Date('2026-12-13T09:00:00Z'),
      files: [{ role: 'evidence-pdf', fileName: 'a.pdf', sha256: 'b'.repeat(64), sizeBytes: 3 }],
      source: 'cli',
      network: buildNetworkEvidence({ ...raw, tls, dns: { ...raw.dns, serverAddressListed: true, problem: 'x' } }),
    });
    assert.deepEqual(checkSchema(JSON.parse(JSON.stringify(record)), SCHEMA), []);
  });
});
