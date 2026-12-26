/**
 * What: Tests for the NTS client, the time-source choice and the RFC 3161
 *   check, without network access.
 * Why: These parts decide which time a capture states and whether a
 *   time-stamp is accepted; they must refuse anything that does not match.
 * Security/quality: The NTS server side is simulated with the same AES-SIV
 *   primitives, so tampering and foreign answers can be tested.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { createCipheriv, createHash, randomBytes, type CipherGCM } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { buildNtsRequest, checkNtsResponse, keRequest, ntpToMs, parseKeResponse } from '../src/nts.ts';
import { parseTimeSource, syncClock, type Measurers } from '../src/timesync.ts';
import { stampBytes, verifyTimeStamp } from '../src/timestamp.ts';
import { OptionError, parseAuthority, readOptions } from '../src/options.ts';

const FIXTURE = new Uint8Array(readFileSync(new URL('../../core/test/fixtures/digicert-hello.tsr', import.meta.url)));
const HELLO = new TextEncoder().encode('hello\n');

/** Builds one NTS-KE record (test helper). */
function rec(type: number, body: number[], critical = true): number[] {
  return [((critical ? 0x80 : 0) | (type >> 8)), type & 0xff, body.length >> 8, body.length & 0xff, ...body];
}

/** Builds an NTP extension field padded to four bytes (test helper). */
function ext(type: number, body: Buffer): Buffer {
  const padded = Buffer.alloc(Math.ceil(body.length / 4) * 4);
  body.copy(padded);
  const head = Buffer.alloc(4);
  head.writeUInt16BE(type);
  head.writeUInt16BE(4 + padded.length, 2);
  return Buffer.concat([head, padded]);
}

/** Simulates a server answer to a request (test helper). */
function serverAnswer(s2c: Buffer, uniqueId: Buffer, origin: Buffer, stratum = 1): Buffer {
  const header = Buffer.alloc(48);
  header[0] = (4 << 3) | 4;
  header[1] = stratum;
  origin.copy(header, 24);
  header.writeUInt32BE(3_974_400_000, 32);
  header.writeUInt32BE(3_974_400_000, 40);
  const signed = Buffer.concat([header, ext(0x0104, uniqueId)]);
  const nonce = randomBytes(16);
  const cipher = createCipheriv('aes-128-siv', s2c, null) as unknown as CipherGCM;
  cipher.setAAD(signed);
  cipher.setAAD(nonce);
  const body = Buffer.concat([cipher.update(Buffer.from('cookie-data-1234')), cipher.final()]);
  const ciphertext = Buffer.concat([cipher.getAuthTag(), body]);
  const lengths = Buffer.alloc(4);
  lengths.writeUInt16BE(16);
  lengths.writeUInt16BE(ciphertext.length, 2);
  return Buffer.concat([signed, ext(0x0404, Buffer.concat([lengths, nonce, ciphertext]))]);
}

describe('NTS key exchange records', () => {
  it('asks for NTPv4 and AES-SIV-CMAC-256 only', () => {
    assert.equal(keRequest().toString('hex'), '800100020000' + '80040002000f' + '80000000');
  });

  it('reads cookies, server and port', () => {
    const data = Buffer.from([
      ...rec(1, [0, 0]), ...rec(4, [0, 15]), ...rec(5, [1, 2, 3], false), ...rec(5, [4, 5], false),
      ...rec(6, [...Buffer.from('ntp.example.org')]), ...rec(7, [0, 124]), ...rec(0, []),
    ]);
    const s = parseKeResponse(data, 'ke.example.org');
    assert.equal(s.cookies.length, 2);
    assert.equal(s.host, 'ntp.example.org');
    assert.equal(s.port, 124);
  });

  it('refuses errors, wrong algorithms, missing cookies and a missing end', () => {
    const ok = [...rec(1, [0, 0]), ...rec(4, [0, 15]), ...rec(5, [1], false)];
    assert.throws(() => parseKeResponse(Buffer.from([...rec(2, [0, 1]), ...rec(0, [])]), 'x.example'));
    assert.throws(() => parseKeResponse(Buffer.from([...rec(1, [0, 0]), ...rec(4, [0, 1]), ...rec(5, [1], false), ...rec(0, [])]), 'x.example'));
    assert.throws(() => parseKeResponse(Buffer.from([...rec(1, [0, 0]), ...rec(4, [0, 15]), ...rec(0, [])]), 'x.example'));
    assert.throws(() => parseKeResponse(Buffer.from(ok), 'x.example'));
    assert.throws(() => parseKeResponse(Buffer.from([...ok, ...rec(99, [1]), ...rec(0, [])]), 'x.example'));
    assert.throws(() => parseKeResponse(Buffer.from([...ok, ...rec(6, [...Buffer.from('bad host!')]), ...rec(0, [])]), 'x.example'));
  });
});

describe('NTS-protected NTP', () => {
  const c2s = randomBytes(32);
  const s2c = randomBytes(32);
  const uniqueId = randomBytes(32);
  const transmit = randomBytes(8);
  const request = buildNtsRequest(c2s, randomBytes(100), uniqueId, transmit, randomBytes(16));

  it('builds a client request with id, cookie and authenticator', () => {
    assert.equal(request[0], 0x23);
    assert.deepEqual(request.subarray(40, 48), transmit);
    assert.equal(request.readUInt16BE(48), 0x0104);
    assert.equal(request.readUInt16BE(48 + 36), 0x0204);
    assert.equal(request.readUInt16BE(48 + 36 + 104), 0x0404);
    assert.equal(request.length, 48 + 36 + 104 + 40);
  });

  it('accepts a genuine answer', () => {
    checkNtsResponse(serverAnswer(s2c, uniqueId, transmit), s2c, uniqueId, transmit);
  });

  it('refuses a changed answer, a wrong key and a foreign answer', () => {
    const answer = serverAnswer(s2c, uniqueId, transmit);
    const changed = Buffer.from(answer);
    changed[44] = (changed[44] as number) ^ 1;
    assert.throws(() => checkNtsResponse(changed, s2c, uniqueId, transmit));
    assert.throws(() => checkNtsResponse(answer, randomBytes(32), uniqueId, transmit));
    assert.throws(() => checkNtsResponse(answer, s2c, randomBytes(32), transmit));
    assert.throws(() => checkNtsResponse(answer, s2c, uniqueId, randomBytes(8)));
    assert.throws(() => checkNtsResponse(serverAnswer(s2c, uniqueId, transmit, 0), s2c, uniqueId, transmit));
    assert.throws(() => checkNtsResponse(answer.subarray(0, 84), s2c, uniqueId, transmit), /not protected/u);
  });

  it('converts NTP time stamps, also after the 2036 era change', () => {
    const b = Buffer.alloc(8);
    b.writeUInt32BE(3_974_400_000);
    b.writeUInt32BE(2 ** 31, 4);
    assert.equal(ntpToMs(b, 0, Date.UTC(2025, 11, 12)), (3_974_400_000 - 2_208_988_800) * 1000 + 500);
    b.writeUInt32BE(100);
    b.writeUInt32BE(0, 4);
    assert.equal(ntpToMs(b, 0, Date.UTC(2036, 1, 8)), (100 + 2 ** 32 - 2_208_988_800) * 1000);
  });
});

describe('syncClock', () => {
  const fail = () => Promise.reject(new Error('blocked'));
  const ok = (offsetMs: number) => () => Promise.resolve({ offsetMs, roundTripMs: 20.04 });

  it('uses NTS when it works', async () => {
    const r = await syncClock('de', { measurers: { nts: ok(12.345), ntp: fail } });
    assert.deepEqual(r.clock, { method: 'nts', server: 'ptbtime1.ptb.de', offsetMs: 12.3, roundTripMs: 20 });
    assert.equal(r.offsetMs, 12.345);
  });

  it('tries the next host, then plain NTP, then the computer clock', async () => {
    let calls = 0;
    const second: Measurers = { nts: (h) => (calls++, h === 'ptbtime2.ptb.de' ? ok(1)() : fail()), ntp: fail };
    assert.equal((await syncClock('de', { measurers: second })).clock.server, 'ptbtime2.ptb.de');
    assert.equal(calls, 2);
    const forged = await syncClock('se', { measurers: { nts: fail, ntp: ok(365 * 24 * 3600 * 1000) } });
    assert.equal(forged.clock.method, 'system');
    assert.equal(forged.offsetMs, 0);
    assert.match(forged.clock.note ?? '', /refused/u);
    const ntp = await syncClock('se', { measurers: { nts: fail, ntp: ok(-3) } });
    assert.equal(ntp.clock.method, 'ntp');
    assert.match(ntp.clock.note ?? '', /NTS failed/u);
    const none = await syncClock('time.example.org', { measurers: { nts: fail, ntp: fail } });
    assert.equal(none.clock.method, 'system');
    assert.equal(none.offsetMs, 0);
  });

  it('accepts built-in codes and host names only', () => {
    assert.equal(parseTimeSource('DE'), 'de');
    assert.equal(parseTimeSource('time.example.org'), 'time.example.org');
    assert.equal(parseTimeSource('localhost'), undefined);
    assert.equal(parseTimeSource('a.b;rm -rf'), undefined);
    assert.equal(parseTimeSource('http://x.example'), undefined);
  });
});

describe('time options', () => {
  it('defaults to PTB and a time-stamp', () => {
    const o = readOptions(['x'], {});
    assert.equal(o.timeSource, 'de');
    assert.equal(o.timestamp, true);
    assert.equal(o.tsa, undefined);
    assert.equal(o.article, true);
    assert.equal(readOptions(['--no-article', 'x'], {}).article, false);
    assert.deepEqual([o.mhtml, o.screenshot, o.wacz], [true, true, true]);
    const off = readOptions(['--no-mhtml', '--no-screenshot', '--no-wacz', 'x'], {});
    assert.deepEqual([off.mhtml, off.screenshot, off.wacz], [false, false, false]);
    assert.equal(o.bundle, 'folder');
    assert.equal(readOptions(['--bundle', 'ZIP', 'x'], {}).bundle, 'zip');
    assert.throws(() => readOptions(['--bundle', 'tar', 'x'], {}), OptionError);
  });

  it('switches both off and takes an own authority', () => {
    const o = readOptions(['--no-time-sync', '--no-timestamp', '--tsa', 'https://tsa.example.eu/tsp', '--tsa-qualified', 'x'], {});
    assert.equal(o.timeSource, undefined);
    assert.equal(o.timestamp, false);
    assert.deepEqual(o.tsa, { name: 'tsa.example.eu', url: 'https://tsa.example.eu/tsp', qualified: true });
  });

  it('refuses bad values', () => {
    assert.throws(() => readOptions(['--time-server', 'nope!', 'x'], {}), OptionError);
    assert.throws(() => readOptions(['--tsa', 'ftp://x.example', 'x'], {}), OptionError);
    assert.equal(parseAuthority('https://user:pw@tsa.example', false), undefined);
  });
});

describe('verifyTimeStamp and stampBytes', () => {
  const digest = createHash('sha256').update(HELLO).digest();

  it('fully checks a real answer, including the chain to a trusted root', async () => {
    const { token, root } = await verifyTimeStamp(FIXTURE, digest, Buffer.from('3c343f00cf59d5f1', 'hex'));
    assert.equal(token.genTime.toISOString(), '2026-12-12T20:22:34.000Z');
    assert.match(root, /DigiCert/u);
  });

  it('refuses a broken signature', async () => {
    const broken = Uint8Array.from(FIXTURE);
    broken[broken.length - 10] = (broken[broken.length - 10] as number) ^ 1;
    await assert.rejects(verifyTimeStamp(broken, digest));
  });

  it('refuses an answer to another request and tries the next authority', async () => {
    const seen: string[] = [];
    const post = (url: string) => {
      seen.push(url);
      return Promise.resolve(FIXTURE);
    };
    const r = await stampBytes(HELLO, [
      { name: 'A', url: 'https://a.example', qualified: false },
      { name: 'B', url: 'https://b.example', qualified: false },
    ], { post });
    assert.equal(r.result, undefined);
    assert.deepEqual(seen, ['https://a.example', 'https://b.example']);
    assert.equal(r.errors.length, 2);
    assert.match(r.errors[0] ?? '', /^A: .*different request/u);
  });
});
