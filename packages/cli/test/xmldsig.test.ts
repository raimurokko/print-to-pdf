/**
 * What: Tests for the XML signature check of trusted lists, with the real
 *   EU list of trusted lists (sequence 399) and with lists signed here.
 * Why: A wrong "valid" would let a forged list declare any authority
 *   qualified. Each kind of tampering must be caught.
 * Security/quality: The fixture is the official, publicly re-usable list
 *   of the European Commission (reuse under Commission Decision
 *   2011/833/EU); it is used only in tests and not shipped. Signing keys
 *   for the other cases are made fresh for each run.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, X509Certificate, constants, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { childElements, exclusiveC14n, parseXml, textOf, XmlError, type XmlElement } from '@print-to-pdf/core';
import { DS, SignatureError, verifySignedXml, type TrustedKey } from '../src/xmldsig.ts';
import { createHash } from 'node:crypto';

const LOTL = readFileSync(new URL('./fixtures/eu-lotl-399.xml', import.meta.url), 'utf8');
const TSL = 'http://uri.etsi.org/02231/v2#';

/** Keys the list of lists names for itself (its first pointer). */
function lotlKeys(): TrustedKey[] {
  const doc = parseXml(new TextEncoder().encode(LOTL));
  const info = childElements(doc.root, TSL, 'SchemeInformation')[0] as XmlElement;
  const pointer = childElements(childElements(info, TSL, 'PointersToOtherTSL')[0] as XmlElement, TSL, 'OtherTSLPointer')[0] as XmlElement;
  const keys: TrustedKey[] = [];
  const walk = (e: XmlElement): void => {
    if (e.local === 'X509Certificate') {
      const cert = new X509Certificate(Buffer.from(textOf(e).replace(/\s/gu, ''), 'base64'));
      keys.push({ publicKey: cert.publicKey, label: cert.subject });
    }
    for (const c of e.children) if (c.kind === 'element') walk(c);
  };
  walk(pointer);
  return keys;
}

const check = (xml: string, keys: readonly TrustedKey[]) => verifySignedXml(parseXml(new TextEncoder().encode(xml)), keys);

describe('XML signature of the EU list of trusted lists', () => {
  const keys = lotlKeys();

  it('checks out with the keys published for it', () => {
    const result = check(LOTL, keys);
    assert.match(result.signer, /EUROPEAN COMMISSION/u);
    assert.equal(result.signingTime, '2026-12-02T14:11:57Z');
  });

  it('fails when one character of the signed data changes', () => {
    const forged = LOTL.replace('https://tl.bundesnetzagentur.de/TL-DE.xml', 'https://tl.bundesnetzagentur.de/TL-DX.xml');
    assert.notEqual(forged, LOTL);
    assert.throws(() => check(forged, keys), /digest does not match/u);
  });

  it('fails when the signed properties change', () => {
    assert.throws(() => check(LOTL.replace('2026-12-02T14:11:57Z', '2026-12-02T14:11:58Z'), keys), /digest does not match/u);
  });

  it('fails with a key that is not trusted', () => {
    const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    assert.throws(() => check(LOTL, [{ publicKey, label: 'other' }]), /not made with a trusted key/u);
  });

  it('refuses a moved or doubled signature (signature wrapping)', () => {
    const start = LOTL.indexOf('<ds:Signature ');
    const end = LOTL.indexOf('</ds:Signature>') + '</ds:Signature>'.length;
    const signature = LOTL.slice(start, end);
    const without = LOTL.slice(0, start) + LOTL.slice(end);
    const moved = without.replace('</SchemeInformation>', `${signature}</SchemeInformation>`);
    assert.throws(() => check(moved, keys), /not where it belongs/u);
    const doubled = LOTL.replace('</SchemeInformation>', `<Extra>${signature}</Extra></SchemeInformation>`);
    assert.throws(() => check(doubled, keys), /Expected one signature/u);
  });

  it('ignores comments, which the signature does not cover', () => {
    assert.doesNotThrow(() => check(LOTL.replace('<SchemeInformation>', '<SchemeInformation><!-- added -->'), keys));
  });

  it('refuses a document type before it gets to the signature', () => {
    assert.throws(() => check(LOTL.replace('<TrustServiceStatusList', '<!DOCTYPE x [<!ENTITY e "e">]><TrustServiceStatusList'), keys), XmlError);
  });
});

/**
 * Signs a small list the way trusted lists are signed (test helper):
 * enveloped, exclusive canonicalisation, XAdES signed properties.
 */
function signList(method: string, digest: string, hash: string, signer: (data: Buffer) => Buffer, extraTransform = ''): string {
  const template = (d1: string, d2: string, value: string): string =>
    '<?xml version="1.0" encoding="UTF-8"?><List xmlns="urn:test"><Data a="1">hello &amp; bye</Data>' +
    `<ds:Signature xmlns:ds="${DS}" Id="S"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>` +
    `<ds:SignatureMethod Algorithm="${method}"/>` +
    `<ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>${extraTransform}` +
    '<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>' +
    `<ds:DigestMethod Algorithm="${digest}"/><ds:DigestValue>${d1}</ds:DigestValue></ds:Reference>` +
    '<ds:Reference Type="http://uri.etsi.org/01903#SignedProperties" URI="#P"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>' +
    `<ds:DigestMethod Algorithm="${digest}"/><ds:DigestValue>${d2}</ds:DigestValue></ds:Reference></ds:SignedInfo>` +
    `<ds:SignatureValue>${value}</ds:SignatureValue><ds:Object><xades:QualifyingProperties xmlns:xades="http://uri.etsi.org/01903/v1.3.2#">` +
    '<xades:SignedProperties Id="P"><xades:SignedSignatureProperties><xades:SigningTime>2026-12-13T10:00:00Z</xades:SigningTime>' +
    '</xades:SignedSignatureProperties></xades:SignedProperties></xades:QualifyingProperties></ds:Object></ds:Signature></List>';
  const digestOf = (text: string): string => createHash(hash).update(text, 'utf8').digest('base64');
  const first = parseXml(new TextEncoder().encode(template('', '', '')));
  const sig = childElements(first.root, DS, 'Signature')[0] as XmlElement;
  const d1 = digestOf(exclusiveC14n(first.root, { exclude: sig }));
  const find = (e: XmlElement, local: string): XmlElement | undefined => {
    if (e.local === local) return e;
    for (const c of e.children) if (c.kind === 'element') { const f = find(c, local); if (f !== undefined) return f; }
    return undefined;
  };
  const d2 = digestOf(exclusiveC14n(find(first.root, 'SignedProperties') as XmlElement));
  const second = parseXml(new TextEncoder().encode(template(d1, d2, '')));
  const info = find(second.root, 'SignedInfo') as XmlElement;
  return template(d1, d2, signer(Buffer.from(exclusiveC14n(info), 'utf8')).toString('base64'));
}

describe('XML signature methods used by national lists', () => {
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const key = (publicKey: KeyObject): TrustedKey[] => [{ publicKey, label: 'test' }];

  it('accepts RSA with SHA-256 and SHA-512', () => {
    const xml = signList('http://www.w3.org/2001/04/xmldsig-more#rsa-sha512', 'http://www.w3.org/2001/04/xmlenc#sha512', 'sha512', (d) => sign('sha512', d, rsa.privateKey));
    assert.equal(check(xml, key(rsa.publicKey)).signingTime, '2026-12-13T10:00:00Z');
    const xml256 = signList('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', 'http://www.w3.org/2001/04/xmlenc#sha256', 'sha256', (d) => sign('sha256', d, rsa.privateKey));
    assert.doesNotThrow(() => check(xml256, key(rsa.publicKey)));
  });

  it('accepts RSA-PSS (as in the German list)', () => {
    const xml = signList('http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1', 'http://www.w3.org/2001/04/xmlenc#sha256', 'sha256', (d) =>
      sign('sha256', d, { key: rsa.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }),
    );
    assert.doesNotThrow(() => check(xml, key(rsa.publicKey)));
  });

  it('accepts ECDSA with the raw signature format of XML signatures', () => {
    const xml = signList('http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256', 'http://www.w3.org/2001/04/xmlenc#sha256', 'sha256', (d) =>
      sign('sha256', d, { key: ec.privateKey, dsaEncoding: 'ieee-p1363' }),
    );
    assert.doesNotThrow(() => check(xml, key(ec.publicKey)));
    assert.throws(() => check(xml, key(rsa.publicKey)), SignatureError);
  });

  it('refuses SHA-1 and unexpected transforms', () => {
    const sha1 = signList('http://www.w3.org/2000/09/xmldsig#rsa-sha1', 'http://www.w3.org/2001/04/xmlenc#sha256', 'sha256', (d) => sign('sha1', d, rsa.privateKey));
    assert.throws(() => check(sha1, key(rsa.publicKey)), /Unsupported signature method/u);
    const xpath = signList('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', 'http://www.w3.org/2001/04/xmlenc#sha256', 'sha256', (d) => sign('sha256', d, rsa.privateKey), '<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"/>');
    assert.throws(() => check(xpath, key(rsa.publicKey)), /Unexpected transforms/u);
  });
});
