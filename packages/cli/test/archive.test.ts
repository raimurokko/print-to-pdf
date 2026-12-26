/**
 * What: Tests for the ZIP writer, the WARC/WACZ writer and the network
 *   recorder.
 * Why: Archives must be readable by other tools: correct ZIP structure and
 *   checksums, consistent WARC lengths and digests, a sorted index.
 * Security/quality: The recorder is fed fake protocol events, including
 *   non-web addresses and oversized or missing bodies.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, it } from 'node:test';
import { crc32, gunzipSync, inflateRawSync } from 'node:zlib';
import { buildZip, readZip as readZipStrict } from '../src/zip.ts';
import { buildWacz, buildWarc, headerPairs, NetworkRecorder, surt, utf8Headers, type EventSession, type Exchange } from '../src/warc.ts';

/** Reads all entries of a ZIP via its central directory (test helper). */
function readZip(zip: Uint8Array): Map<string, Buffer> {
  const buf = Buffer.from(zip);
  const end = buf.length - 22;
  assert.equal(buf.readUInt32LE(end), 0x06054b50);
  const count = buf.readUInt16LE(end + 10);
  let at = buf.readUInt32LE(end + 16);
  const out = new Map<string, Buffer>();
  for (let i = 0; i < count; i += 1) {
    assert.equal(buf.readUInt32LE(at), 0x02014b50);
    const method = buf.readUInt16LE(at + 10);
    const crc = buf.readUInt32LE(at + 16);
    const size = buf.readUInt32LE(at + 20);
    const nameLength = buf.readUInt16LE(at + 28);
    const local = buf.readUInt32LE(at + 42);
    const name = buf.subarray(at + 46, at + 46 + nameLength).toString('utf8');
    const start = local + 30 + buf.readUInt16LE(local + 26);
    const raw = buf.subarray(start, start + size);
    const data = method === 8 ? inflateRawSync(raw) : raw;
    assert.equal(crc32(data), crc, name);
    out.set(name, data);
    at += 46 + nameLength;
  }
  return out;
}

const EXCHANGE: Exchange = {
  url: 'https://www.example.org/a?b=2&a=1',
  method: 'GET',
  requestHeaders: [['User-Agent', 'test']],
  status: 200,
  statusText: '',
  responseHeaders: [['content-type', 'text/html'], ['content-encoding', 'gzip'], ['content-length', '5'], ['set-cookie', 'a=1'], ['set-cookie', 'b=2']],
  body: new TextEncoder().encode('<p>hallo</p>'),
  mime: 'text/html',
  date: new Date('2026-12-12T10:00:00Z'),
};

describe('crc32', () => {
  it('matches the standard check values', async () => {
    const { crc32 } = await import('@print-to-pdf/core');
    assert.equal(crc32(new TextEncoder().encode('123456789')), 0xcbf43926);
    assert.equal(crc32(new TextEncoder().encode('hello')), 0x3610a686);
  });
});

describe('redactUrlSecrets', () => {
  it('blanks out secret values, fragments and user info, keeps the rest', async () => {
    const { redactUrlSecrets } = await import('@print-to-pdf/core');
    const r = redactUrlSecrets('https://u:p@example.org/cb?code=abc&page=2&access_token=t&X-Amz-Signature=s#id_token=x');
    assert.equal(r.changed, true);
    assert.equal(r.url, 'https://example.org/cb?code=REDACTED&page=2&access_token=REDACTED&X-Amz-Signature=REDACTED#REDACTED');
    assert.deepEqual(redactUrlSecrets('https://example.org/a?page=2'), { url: 'https://example.org/a?page=2', changed: false });
  });
});

describe('NetworkRecorder without credentials', () => {
  it('drops request bodies, redacts addresses and catches vendor headers', async () => {
    const handlers = new Map<string, (p: unknown) => void>();
    const session: EventSession = {
      on: (event, handler) => handlers.set(event, handler),
      send: async (method) => (method === 'Network.getResponseBody' ? { body: 'x', base64Encoded: false } : {}),
    };
    const recorder = await NetworkRecorder.start(session, { stripCredentials: true });
    const fire = (event: string, p: unknown) => handlers.get(event)?.(p);
    // Long, unique values: a short one such as "123" also turns up in a time
    // of day by chance, and the test would fail with nothing leaked.
    const secret = { code: 'secret-in-address', body: 'secret-in-body', key: 'secret-in-key', csrf: 'secret-in-csrf', token: 'secret-in-redirect', session: 'secret-in-session' };
    fire('Network.requestWillBeSent', { requestId: 'a', request: { url: `https://example.org/login?code=${secret.code}`, method: 'POST', postData: `password=${secret.body}`, headers: { 'X-Api-Key': secret.key, 'X-CSRFToken': secret.csrf, Accept: '*/*' } } });
    fire('Network.requestWillBeSent', { requestId: 'a', request: { url: 'https://example.org/home', method: 'GET', headers: {} }, redirectResponse: { status: 302, headers: { Location: `https://example.org/home?token=${secret.token}`, 'X-Session-Id': secret.session } } });
    fire('Network.responseReceived', { requestId: 'a', response: { status: 200, headers: { 'Content-Type': 'text/html' } } });
    fire('Network.loadingFinished', { requestId: 'a' });
    fire('Network.requestWillBeSent', { requestId: 'big', request: { url: 'https://example.org/big.bin', method: 'GET', headers: {} } });
    fire('Network.responseReceived', { requestId: 'big', response: { status: 200, headers: {} } });
    fire('Network.loadingFinished', { requestId: 'big', encodedDataLength: 60 * 1024 * 1024 });
    const all = await recorder.finish();
    const text = JSON.stringify(all.map((x) => ({ ...x, body: new TextDecoder().decode(x.body), requestBody: x.requestBody === undefined ? undefined : new TextDecoder().decode(x.requestBody) })));
    for (const gone of [...Object.values(secret), 'X-Api-Key', 'X-CSRFToken', 'X-Session-Id']) assert.ok(!text.includes(gone), gone);
    assert.match(text, /X-Archive-Request-Body-Removed","23 bytes/u);
    assert.match(text, /X-Archive-Redacted/u);
    assert.equal(all[0]?.url, 'https://example.org/login?code=REDACTED');
    assert.equal(recorder.redacted, 1);
    assert.equal(recorder.skipped, 1);
  });

  it('drops sign-in headers when asked', async () => {
    const handlers = new Map<string, (p: unknown) => void>();
    const session: EventSession = {
      on: (event, handler) => handlers.set(event, handler),
      send: async (method) => (method === 'Network.getResponseBody' ? { body: 'x', base64Encoded: false } : {}),
    };
    const recorder = await NetworkRecorder.start(session, { stripCredentials: true });
    handlers.get('Network.requestWillBeSent')?.({ requestId: 'a', request: { url: 'https://example.org/', method: 'GET', headers: { Cookie: 'sid=1', Authorization: 'Bearer x', Accept: '*/*' } } });
    handlers.get('Network.responseReceived')?.({ requestId: 'a', response: { status: 200, headers: { 'Set-Cookie': 'sid=2', 'Content-Type': 'text/html' } } });
    handlers.get('Network.loadingFinished')?.({ requestId: 'a' });
    const [x] = await recorder.finish();
    assert.deepEqual(x?.requestHeaders, [['Accept', '*/*']]);
    assert.ok(!x?.responseHeaders.some(([n]) => /cookie/iu.test(n)));
  });
});

describe('buildZip', () => {
  it('writes stored and deflated entries that read back with matching CRC', async () => {
    const zip = await buildZip([
      { name: 'a/b.txt', data: new TextEncoder().encode('hello '.repeat(100)), deflate: true },
      { name: 'c.bin', data: Uint8Array.of(1, 2, 3), deflate: false },
    ], new Date('2026-12-12T10:00:00Z'));
    const files = readZip(zip);
    assert.equal(files.get('a/b.txt')?.toString(), 'hello '.repeat(100));
    assert.deepEqual([...(files.get('c.bin') ?? [])], [1, 2, 3]);
  });

  it('refuses unsafe names', async () => {
    for (const name of ['../x', 'a/../b', '.', '/abs', 'a\\b', 'a//b', '', 'c:x', 'a\u0000b', ' x']) {
      await assert.rejects(buildZip([{ name, data: new Uint8Array(0), deflate: false }], new Date()), TypeError);
    }
  });
});

describe('readZip', () => {
  const zipP = buildZip([
    { name: 'f__ptp/ä b.json', data: new TextEncoder().encode('{"a":1}'.repeat(50)), deflate: true },
    { name: 'f__ptp/x.pdf', data: Uint8Array.of(1, 2, 3), deflate: false },
  ], new Date('2026-12-12T10:00:00Z'));

  it('reads back what buildZip wrote, including non-ASCII names', async () => {
    const files = readZipStrict(await zipP);
    assert.equal(new TextDecoder().decode(files.get('f__ptp/ä b.json')), '{"a":1}'.repeat(50));
    assert.deepEqual([...(files.get('f__ptp/x.pdf') ?? [])], [1, 2, 3]);
  });

  it('refuses damaged data, a lying size and bad names', async () => {
    const zip = await zipP;
    const damaged = Uint8Array.from(zip);
    const at = Buffer.from(damaged).indexOf(Buffer.from([1, 2, 3]));
    damaged[at] = 9;
    assert.throws(() => readZipStrict(damaged), /Damaged/u);
    const lying = Buffer.from(zip);
    const central = lying.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
    lying.writeUInt32LE(5, central + 24);
    assert.throws(() => readZipStrict(new Uint8Array(lying)));
    const evil = Buffer.from(await buildZip([{ name: 'aa/b', data: Uint8Array.of(1), deflate: false }], new Date()));
    for (let i = evil.indexOf(Buffer.from('aa/b')); i !== -1; i = evil.indexOf(Buffer.from('aa/b'), i + 1)) evil.write('../b', i);
    assert.throws(() => readZipStrict(new Uint8Array(evil)), /Bad entry name/u);
    assert.throws(() => readZipStrict(Uint8Array.of(1, 2, 3)), /Not a ZIP/u);
  });
});

describe('WARC and WACZ', () => {
  it('splits repeated headers and drops bad ones', () => {
    assert.deepEqual(headerPairs({ 'set-cookie': 'a=1\nb=2', ':status': '200', 'bad name': 'x', ok: 'v\u0007w' }), [
      ['set-cookie', 'a=1'], ['set-cookie', 'b=2'], ['ok', 'v w'],
    ]);
  });

  it('marks text bodies as UTF-8 and notes the re-encoding', () => {
    assert.deepEqual(utf8Headers([['Content-Type', 'text/html; charset=ISO-8859-1'], ['x', 'y']]), [
      ['Content-Type', 'text/html; charset=utf-8'], ['x', 'y'], ['X-Archive-Body-Note', 'text body decoded by the browser and stored as UTF-8'],
    ]);
  });

  it('builds SURT keys like replay tools do', () => {
    assert.equal(surt('https://www.Example.org/Path?b=2&a=1'), 'org,example)/path?a=1&b=2');
    assert.equal(surt('http://example.org:8080/'), 'org,example:8080)/');
  });

  it('writes consistent records and an index that points to them', async () => {
    const { warc, cdx } = await buildWarc([EXCHANGE], { software: 'test 1', date: new Date('2026-12-12T10:00:00Z') });
    const text = gunzipSync(warc).toString('latin1');
    assert.equal((text.match(/^WARC\/1\.1\r\n/gmu) ?? []).length, 3);
    assert.match(text, /WARC-Type: warcinfo/u);
    assert.match(text, /HTTP\/1\.1 200 OK\r\n/u);
    assert.doesNotMatch(text, /content-encoding/iu);
    assert.match(text, /set-cookie: a=1\r\nset-cookie: b=2\r\nContent-Length: 12\r\n\r\n<p>hallo<\/p>/u);
    assert.match(text, /GET \/a\?b=2&a=1 HTTP\/1\.1\r\nHost: www\.example\.org\r\n/u);
    const [key, stamp, json] = cdx.trim().split(' ', 3).length === 3 ? [cdx.split(' ')[0], cdx.split(' ')[1], cdx.slice(cdx.indexOf('{'))] : [];
    assert.equal(key, 'org,example)/a?a=1&b=2');
    assert.equal(stamp, '20261212100000');
    const fields = JSON.parse(json ?? '{}') as { offset: string; length: string; digest: string };
    const member = gunzipSync(Buffer.from(warc).subarray(Number(fields.offset), Number(fields.offset) + Number(fields.length))).toString('latin1');
    assert.match(member, /^WARC\/1\.1\r\nWARC-Type: response/u);
    assert.equal(fields.digest, `sha256:${createHash('sha256').update(EXCHANGE.body).digest('hex')}`);
  });

  it('packs a WACZ whose datapackage lists every file with its hash', async () => {
    const files = readZip(await buildWacz([EXCHANGE], { url: EXCHANGE.url, title: 'T', date: EXCHANGE.date, software: 'test 1' }));
    assert.deepEqual([...files.keys()].sort(), ['archive/data.warc.gz', 'datapackage-digest.json', 'datapackage.json', 'indexes/index.cdx', 'pages/pages.jsonl']);
    const dp = JSON.parse(files.get('datapackage.json')?.toString() ?? '{}') as { wacz_version: string; resources: Array<{ path: string; hash: string; bytes: number }> };
    assert.equal(dp.wacz_version, '1.1.1');
    for (const r of dp.resources) {
      const data = files.get(r.path) ?? Buffer.alloc(0);
      assert.equal(r.bytes, data.length);
      assert.equal(r.hash, `sha256:${createHash('sha256').update(data).digest('hex')}`);
    }
    const digest = JSON.parse(files.get('datapackage-digest.json')?.toString() ?? '{}') as { hash: string };
    assert.equal(digest.hash, `sha256:${createHash('sha256').update(files.get('datapackage.json') ?? '').digest('hex')}`);
    const pages = (files.get('pages/pages.jsonl')?.toString() ?? '').trim().split('\n');
    assert.equal((JSON.parse(pages[0] ?? '{}') as { format: string }).format, 'json-pages-1.0');
    assert.equal((JSON.parse(pages[1] ?? '{}') as { url: string }).url, EXCHANGE.url);
  });
});

describe('NetworkRecorder', () => {
  it('records answers and redirects, skips non-web addresses and missing bodies', async () => {
    const handlers = new Map<string, (p: unknown) => void>();
    const bodies: Record<string, unknown> = {
      r1: { body: 'PGgxPmhpPC9oMT4=', base64Encoded: true },
      r3: undefined,
    };
    const session: EventSession = {
      on: (event, handler) => handlers.set(event, handler),
      send: async (method, params) => (method === 'Network.getResponseBody' ? bodies[String(params?.['requestId'])] : {}),
    };
    const recorder = await NetworkRecorder.start(session);
    const fire = (event: string, p: unknown) => handlers.get(event)?.(p);
    fire('Network.requestWillBeSent', { requestId: 'r1', request: { url: 'http://example.org/', method: 'GET', headers: {} }, wallTime: 1_800_000_000 });
    fire('Network.requestWillBeSent', { requestId: 'r1', request: { url: 'https://example.org/', method: 'GET', headers: {} }, wallTime: 1_800_000_001, redirectResponse: { status: 301, headers: { location: 'https://example.org/' } } });
    fire('Network.responseReceived', { requestId: 'r1', response: { status: 200, headers: { 'content-type': 'text/html' }, mimeType: 'text/html' } });
    fire('Network.loadingFinished', { requestId: 'r1' });
    fire('Network.requestWillBeSent', { requestId: 'r2', request: { url: 'data:text/plain,x', method: 'GET', headers: {} } });
    fire('Network.responseReceived', { requestId: 'r2', response: { status: 200, headers: {} } });
    fire('Network.loadingFinished', { requestId: 'r2' });
    fire('Network.requestWillBeSent', { requestId: 'r3', request: { url: 'https://example.org/x.js', method: 'GET', headers: {} } });
    fire('Network.responseReceived', { requestId: 'r3', response: { status: 200, headers: {} } });
    fire('Network.loadingFinished', { requestId: 'r3' });
    const exchanges = await recorder.finish();
    assert.deepEqual(exchanges.map((x) => [x.url, x.status]), [['http://example.org/', 301], ['https://example.org/', 200]]);
    assert.equal(new TextDecoder().decode(exchanges[1]?.body), '<h1>hi</h1>');
    assert.equal(recorder.skipped, 1);
  });
});
