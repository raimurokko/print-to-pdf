/**
 * What: Tests for signing web archives (WACZ Signing and Verification 0.1.0,
 *   anonymous mode) and for extra time-stamps from further authorities.
 * Why: A signature must be readable by the Webrecorder tools and must fail
 *   on any change; extra stamps must be written beside the main one and be
 *   checked, never silently accepted.
 * Security/quality: Checks interoperability with WebCrypto exactly as the
 *   Webrecorder player does it (ECDSA P-384, SHA-256, raw signature, SPKI
 *   key), wrong keys, tampered packages and extra fields; the key file is
 *   created with mode 0600 and never overwritten.
 */
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { buildPdfDocumentInfo, buildWacz, buildZip, evidenceForCapture, extraTimestampName, type Capture, type Exchange } from '@print-to-pdf/core';
import { checkFolder } from '../src/check.ts';
import { checkWaczSignature, loadWaczKey, publicKeyOf, waczSigner, writeNewWaczKey } from '../src/waczsign.ts';
import { saveBundle } from '../src/writer.ts';
import { openZip } from '../src/zip.ts';

const date = new Date('2026-12-13T10:00:00Z');
const exchanges: Exchange[] = [
  { url: 'https://example.org/', method: 'GET', status: 200, statusText: 'OK', mime: 'text/html', requestHeaders: [], responseHeaders: [['content-type', 'text/html']], body: new TextEncoder().encode('<p>hi</p>'), date },
];
const page = { url: 'https://example.org/', title: 'Example', date, software: 'print-to-pdf test' };

let root = '';
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** Replaces one entry of a WACZ and packs it again (test helper). */
async function replaceEntry(wacz: Uint8Array, name: string, change: (text: string) => string): Promise<Uint8Array> {
  const zip = openZip(wacz);
  const entries = zip.names.map((n) => {
    const data = zip.read(n) as Uint8Array;
    return { name: n, data: n === name ? new TextEncoder().encode(change(new TextDecoder().decode(data))) : data, deflate: true };
  });
  return buildZip(entries, date);
}

describe('WACZ signing', () => {
  it('makes a key file only the user can read, and never overwrites it', async () => {
    root = await mkdtemp(join(tmpdir(), 'ptp-wacz-'));
    const file = join(root, 'key.txt');
    const made = await writeNewWaczKey(file);
    assert.equal((await stat(file)).mode & 0o777, process.platform === 'win32' ? (await stat(file)).mode & 0o777 : 0o600);
    const key = loadWaczKey(await readFile(file, 'utf8'));
    assert.equal(publicKeyOf(key).sha256, made.sha256);
    await assert.rejects(writeNewWaczKey(file));
  });

  it('accepts PEM and Base64 P-384 keys only', () => {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    assert.ok(loadWaczKey(privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()));
    const p256 = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
    assert.throws(() => loadWaczKey(p256.export({ type: 'pkcs8', format: 'der' }).toString('base64')), /P-384/u);
    assert.throws(() => loadWaczKey('not a key'), /not a private key/u);
  });

  it('signs so that WebCrypto verifies it like the Webrecorder player', async () => {
    const key = generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).privateKey;
    const wacz = await buildWacz(exchanges, page, waczSigner(key));
    const digest = JSON.parse(new TextDecoder().decode(openZip(wacz).read('datapackage-digest.json'))) as { hash: string; signedData: Record<string, string> };
    assert.deepEqual(Object.keys(digest.signedData).sort(), ['created', 'hash', 'publicKey', 'signature', 'software', 'version']);
    assert.equal(digest.signedData['hash'], digest.hash);
    assert.equal(digest.signedData['created'], date.toISOString());
    const pub = await crypto.subtle.importKey('spki', Buffer.from(digest.signedData['publicKey'] ?? '', 'base64'), { name: 'ECDSA', namedCurve: 'P-384' }, false, ['verify']);
    const ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, Buffer.from(digest.signedData['signature'] ?? '', 'base64'), new TextEncoder().encode(digest.hash));
    assert.equal(ok, true);
    const check = checkWaczSignature(wacz);
    assert.equal(check.status, 'valid');
    assert.equal(check.status === 'valid' ? check.publicKeySha256 : '', publicKeyOf(key).sha256);
  });

  it('finds unsigned archives, changes and foreign fields', async () => {
    assert.deepEqual(checkWaczSignature(await buildWacz(exchanges, page)), { status: 'none' });
    const key = generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).privateKey;
    const wacz = await buildWacz(exchanges, page, waczSigner(key));
    const changedPackage = await replaceEntry(wacz, 'datapackage.json', (t) => t.replace('Example', 'Changed'));
    assert.equal(checkWaczSignature(changedPackage).status, 'invalid');
    const extraField = await replaceEntry(wacz, 'datapackage-digest.json', (t) => {
      const d = JSON.parse(t) as { signedData: Record<string, string> };
      d.signedData['domain'] = 'example.org';
      return JSON.stringify(d);
    });
    assert.match(checkWaczSignature(extraField).status === 'invalid' ? (checkWaczSignature(extraField) as { problem: string }).problem : '', /anonymous format/u);
    const otherKey = generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).privateKey;
    const swapped = await replaceEntry(wacz, 'datapackage-digest.json', (t) => {
      const d = JSON.parse(t) as { signedData: Record<string, string> };
      d.signedData['publicKey'] = publicKeyOf(otherKey).base64;
      return JSON.stringify(d);
    });
    assert.equal(checkWaczSignature(swapped).status, 'invalid');
    assert.equal(checkWaczSignature(Uint8Array.of(1, 2, 3)).status, 'invalid');
  });
});

describe('extra time-stamps', () => {
  it('names extra stamp files and refuses other numbers', () => {
    assert.equal(extraTimestampName(2), 'manifest.2.tsr');
    assert.throws(() => extraTimestampName(1));
    assert.throws(() => extraTimestampName(100));
  });

  it('writes extra stamps beside the main one and checks each of them', async () => {
    root = root === '' ? await mkdtemp(join(tmpdir(), 'ptp-wacz-')) : root;
    const out = await mkdtemp(join(root, 'stamps-'));
    const capture: Capture = {
      pdf: Uint8Array.of(1, 2, 3), sha256: '', suggestedName: 'a.pdf', baseName: 'a', url: 'https://example.com/a', finalUrl: 'https://example.com/a',
      title: 'A', retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, 3), notes: [],
      docInfo: buildPdfDocumentInfo({ url: 'https://example.com/a', title: 'A', retrievedAt: date, offsetMinutes: 60 }),
    };
    // A real time-stamp over other data stands in for each answer: the
    // files must be written, and the check must call them invalid.
    const foreign = new Uint8Array(await readFile(new URL('../../core/test/fixtures/digicert-hello.tsr', import.meta.url)));
    const saved = await saveBundle(out, capture, {
      pdf: capture.pdf,
      pdfa: { target: '2u', validated: false },
      tlp: 'TLP:CLEAR',
      makeRecord: (id, files) => evidenceForCapture(capture, { id, files, source: 'cli' }),
      stampManifest: () => Promise.resolve({ response: foreign, genTime: date, extra: [{ response: foreign, genTime: date, authority: 'B' }, { response: foreign, genTime: date, authority: 'C' }] }),
    });
    for (const name of ['manifest.tsr', 'manifest.2.tsr', 'manifest.3.tsr']) assert.ok((await stat(join(saved.folder, name))).isFile(), name);
    const result = await checkFolder(saved.folder);
    assert.deepEqual(result.unlisted, []);
    assert.deepEqual(
      result.extraTimestamps?.map((t) => `${t.file}:${t.status}`),
      ['manifest.2.tsr:invalid', 'manifest.3.tsr:invalid'],
    );
    assert.equal(result.ok, false);
  });
});
