/**
 * What: Tests for the DER reader and for RFC 3161 requests and responses.
 * Why: Time-stamp answers come from remote servers; parsing and matching
 *   must be strict and correct.
 * Security/quality: Uses a real answer of a public authority over the
 *   SHA-256 of "hello\n" (fixture), plus broken copies of it.
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { decodeOid, derChildren, derEncode, encodeOid, encodeUnsigned, integerHex, readDer, readDerExact, subjectKeyIdentifier, subjectPublicKeyBits, TAG } from '../src/der.ts';
import { X509Certificate } from 'node:crypto';
import { buildTimeStampRequest, checkTimeStamp, readTimeStampResponse, readTstInfo, TimeStampError, verifyTokenSignature } from '../src/tsa.ts';

const FIXTURE = new Uint8Array(readFileSync(new URL('./fixtures/digicert-hello.tsr', import.meta.url)));
const DIGEST = new Uint8Array(createHash('sha256').update('hello\n').digest());
const NONCE = Buffer.from('3c343f00cf59d5f1', 'hex');

describe('DER', () => {
  it('encodes and decodes OIDs', () => {
    for (const oid of ['2.16.840.1.101.3.4.2.1', '1.2.840.113549.1.9.16.1.4', '2.5.4.3']) {
      assert.equal(decodeOid(readDer(encodeOid(oid))), oid);
    }
  });

  it('keeps unsigned integers positive', () => {
    assert.equal(Buffer.from(encodeUnsigned(Uint8Array.of(0x80, 1))).toString('hex'), '0203008001');
    assert.equal(Buffer.from(encodeUnsigned(Uint8Array.of(0, 0, 5))).toString('hex'), '020105');
    assert.equal(integerHex(readDer(encodeUnsigned(Uint8Array.of(0xff)))), 'ff');
  });

  it('refuses truncated, over-long and trailing data', () => {
    assert.throws(() => readDer(Uint8Array.of(0x30, 0x05, 1, 2)), RangeError);
    assert.throws(() => readDer(Uint8Array.of(0x30, 0x85, 1, 1, 1, 1, 1)), RangeError);
    assert.throws(() => readDer(Uint8Array.of(0x30, 0x80, 0, 0)), RangeError);
    assert.throws(() => readDerExact(Uint8Array.of(0x05, 0x00, 0x00)), RangeError);
  });
});

describe('buildTimeStampRequest', () => {
  it('asks for a SHA-256 imprint, a nonce and the certificate', () => {
    const req = readDerExact(buildTimeStampRequest(DIGEST, NONCE));
    const [version, imprint, nonce, certReq] = derChildren(req);
    assert.equal(integerHex(version!), '01');
    const [alg, hash] = derChildren(imprint!);
    assert.equal(decodeOid(derChildren(alg!)[0]!), '2.16.840.1.101.3.4.2.1');
    assert.deepEqual(Buffer.from(hash!.value), Buffer.from(DIGEST));
    assert.equal(integerHex(nonce!), '3c343f00cf59d5f1');
    assert.deepEqual([...certReq!.value], [0xff]);
  });

  it('refuses digests of the wrong size', () => {
    assert.throws(() => buildTimeStampRequest(new Uint8Array(20), NONCE), TypeError);
  });
});

describe('readTimeStampResponse and checkTimeStamp', () => {
  it('reads time, serial, nonce, certificates and signer', async () => {
    const token = readTimeStampResponse(FIXTURE);
    assert.equal(token.genTime.toISOString(), '2026-12-12T20:22:34.000Z');
    assert.equal(token.nonce, '3c343f00cf59d5f1');
    assert.equal(token.imprintHash, 'SHA-256');
    assert.equal(token.certificates.length, 3);
    assert.equal(token.signer.signedAttributes[0], 0x31);
    await checkTimeStamp(token, DIGEST, NONCE);
  });

  it('refuses a token for another digest or another request', async () => {
    const token = readTimeStampResponse(FIXTURE);
    const other = new Uint8Array(DIGEST);
    other[0] = (other[0] as number) ^ 1;
    await assert.rejects(checkTimeStamp(token, other, NONCE), TimeStampError);
    await assert.rejects(checkTimeStamp(token, DIGEST, Buffer.from('0102030405060708', 'hex')), TimeStampError);
  });

  it('notices a changed signed content', async () => {
    const token = readTimeStampResponse(FIXTURE);
    const content = new Uint8Array(token.content);
    content[content.length - 1] = (content[content.length - 1] as number) ^ 1;
    await assert.rejects(checkTimeStamp({ ...token, content }, DIGEST, NONCE), TimeStampError);
  });

  it('refuses a rejection, truncated data and trailing bytes', () => {
    const rejection = Uint8Array.of(0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02);
    assert.throws(() => readTimeStampResponse(rejection), TimeStampError);
    assert.throws(() => readTimeStampResponse(FIXTURE.subarray(0, 500)), RangeError);
    assert.throws(() => readTimeStampResponse(Uint8Array.from([...FIXTURE, 0])), RangeError);
  });
});

describe('verifyTokenSignature', () => {
  it('accepts the real signature and refuses a changed one or a missing certificate', async () => {
    const token = readTimeStampResponse(FIXTURE);
    await verifyTokenSignature(token);
    const signature = Uint8Array.from(token.signer.signature);
    signature[10] = (signature[10] as number) ^ 1;
    await assert.rejects(verifyTokenSignature({ ...token, signer: { ...token.signer, signature } }), TimeStampError);
    const attrs = Uint8Array.from(token.signer.signedAttributes);
    attrs[attrs.length - 1] = (attrs[attrs.length - 1] as number) ^ 1;
    await assert.rejects(verifyTokenSignature({ ...token, signer: { ...token.signer, signedAttributes: attrs } }), TimeStampError);
    await assert.rejects(verifyTokenSignature({ ...token, certificates: [] }), /missing/u);
  });
});

/**
 * Builds a minimal TSTInfo with the given extensions (test helper).
 * Fields: version, policy, imprint, serial, genTime, [1] extensions.
 */
function tstInfo(extensions?: Uint8Array): Uint8Array {
  const imprint = derEncode(TAG.sequence, derEncode(TAG.sequence, encodeOid('2.16.840.1.101.3.4.2.1'), derEncode(TAG.null)), derEncode(TAG.octetString, DIGEST));
  const parts = [
    derEncode(TAG.integer, Uint8Array.of(1)),
    encodeOid('1.2.3.4'),
    imprint,
    derEncode(TAG.integer, Uint8Array.of(7)),
    derEncode(TAG.generalizedTime, new TextEncoder().encode('20261213100000Z')),
  ];
  if (extensions !== undefined) parts.push(derEncode(0xa1, extensions));
  return derEncode(TAG.sequence, ...parts);
}

/** One Extension: OID and value (test helper). */
function extension(oid: string, value: Uint8Array): Uint8Array {
  return derEncode(TAG.sequence, encodeOid(oid), derEncode(TAG.octetString, value));
}

describe('qualified time-stamp statement', () => {
  it('is missing in the public, not qualified authority\'s answer', () => {
    assert.equal(readTimeStampResponse(FIXTURE).qualifiedStatement, false);
  });

  it('is found inside qcStatements, as ETSI EN 319 422 says', () => {
    const statements = derEncode(TAG.sequence, derEncode(TAG.sequence, encodeOid('0.4.0.19422.1.1')));
    assert.equal(readTstInfo(tstInfo(extension('1.3.6.1.5.5.7.1.3', statements))).qualifiedStatement, true);
  });

  it('is not claimed for other statements, other extensions or broken values', () => {
    const other = derEncode(TAG.sequence, derEncode(TAG.sequence, encodeOid('0.4.0.1862.1.1')));
    assert.equal(readTstInfo(tstInfo(extension('1.3.6.1.5.5.7.1.3', other))).qualifiedStatement, false);
    assert.equal(readTstInfo(tstInfo(extension('2.5.29.15', Uint8Array.of(0x03, 0x01, 0x00)))).qualifiedStatement, false);
    assert.equal(readTstInfo(tstInfo(extension('1.3.6.1.5.5.7.1.3', Uint8Array.of(0x30, 0x05, 0x01)))).qualifiedStatement, false);
    assert.equal(readTstInfo(tstInfo()).qualifiedStatement, false);
  });
});

describe('certificate key identifiers', () => {
  it('reads the stated identifier and the key bits it is computed from', () => {
    for (const der of readTimeStampResponse(FIXTURE).certificates) {
      const stated = subjectKeyIdentifier(der);
      const bits = subjectPublicKeyBits(new Uint8Array(new X509Certificate(der).publicKey.export({ type: 'spki', format: 'der' })));
      assert.ok(stated !== undefined && /^[0-9a-f]+$/u.test(stated));
      assert.equal(createHash('sha1').update(bits as Uint8Array).digest('hex'), stated);
    }
    assert.equal(subjectKeyIdentifier(Uint8Array.of(0x30, 0x00)), undefined);
    assert.equal(subjectPublicKeyBits(Uint8Array.of(1, 2)), undefined);
  });
});
