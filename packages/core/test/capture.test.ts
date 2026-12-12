/**
 * What: Tests for the shared capture flow and the PDF metadata writer, using
 *   a fake DevTools connection.
 * Why: The real browser is exercised by the front ends; here the order of
 *   commands, the reset of print media and the written metadata are checked.
 * Security/quality: Covers failure paths (non-web page, empty PDF, print
 *   error) to make sure the media emulation is always reset.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { PDFDocument } from 'pdf-lib';
import { PageChangedError, capturePage, evidenceForCapture, sha256Hex, type CdpSend } from '../src/index.ts';

async function samplePdfBase64(): Promise<string> {
  const doc = await PDFDocument.create();
  doc.addPage([595, 842]);
  return Buffer.from(await doc.save({ useObjectStreams: false })).toString('base64');
}

function fakeBrowser(page: { title: string; url: string }, pdf: string | Error, later?: { title: string; url: string }) {
  const calls: Array<{ method: string; params: Record<string, unknown> | undefined }> = [];
  let reads = 0;
  const send: CdpSend = async (method, params) => {
    calls.push({ method, params });
    if (method === 'Page.getNavigationHistory') {
      reads += 1;
      return { currentIndex: 1, entries: [{ url: 'https://old.example/', title: 'Old' }, reads > 1 && later !== undefined ? later : page] };
    }
    if (method === 'Page.printToPDF') {
      if (pdf instanceof Error) throw pdf;
      return { data: pdf };
    }
    return {};
  };
  return { send, calls };
}

const now = () => new Date('2026-12-11T21:15:03Z');
const heise = 'https://www.heise.de/news/Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing-11558144.html';

describe('capturePage', () => {
  it('prints with print media, resets it and writes metadata', async () => {
    const { send, calls } = fakeBrowser({ title: 'Jugendherbergen warnen | heise online', url: heise }, await samplePdfBase64());
    const capture = await capturePage(send, { locale: 'de', now, requestedUrl: 'https://heise.de/-11558144' });
    assert.deepEqual(calls.map((c) => c.method), ['Page.getNavigationHistory', 'Emulation.setEmulatedMedia', 'Page.printToPDF', 'Emulation.setEmulatedMedia', 'Page.getNavigationHistory']);
    assert.deepEqual(calls[1]?.params, { media: 'print' });
    assert.deepEqual(calls[3]?.params, { media: '' });
    assert.equal(calls[2]?.params?.['printBackground'], false);
    assert.equal(capture.suggestedName, 'Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing.pdf');
    assert.equal(capture.sha256, await sha256Hex(capture.pdf));

    const doc = await PDFDocument.load(capture.pdf, { updateMetadata: false });
    assert.equal(doc.getTitle(), 'Jugendherbergen warnen | heise online');
    assert.equal(doc.getSubject(), heise);
    assert.equal(doc.getCreationDate()?.toISOString(), '2026-12-11T21:15:03.000Z');
    assert.match(doc.getCreator() ?? '', /^print-to-pdf /);

    assert.equal(capture.baseName, 'Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing');
    const record = evidenceForCapture(capture, {
      id: '2026-12-11_221503_x__ptp',
      files: [{ role: 'evidence-pdf', fileName: 'x.pdf', sha256: capture.sha256, sizeBytes: capture.pdf.byteLength }],
      source: 'cli',
    });
    assert.equal(record.url, 'https://heise.de/-11558144');
    assert.equal(record.finalUrl, heise);
    assert.equal(record.redirected, true);
    assert.equal(record.files[0]?.fileName, 'x.pdf');
    assert.equal(record.files[0]?.sizeBytes, capture.pdf.byteLength);
  });

  it('keeps umlauts in the PDF title', async () => {
    const { send } = fakeBrowser({ title: 'Datenleck in München', url: 'https://example.com/a' }, await samplePdfBase64());
    const capture = await capturePage(send, { locale: 'de', now });
    const doc = await PDFDocument.load(capture.pdf, { updateMetadata: false });
    assert.equal(doc.getTitle(), 'Datenleck in München');
  });

  it('refuses non-web pages without printing', async () => {
    const { send, calls } = fakeBrowser({ title: 'Settings', url: 'chrome://settings/' }, await samplePdfBase64());
    await assert.rejects(capturePage(send, { locale: 'de', now }), TypeError);
    assert.ok(!calls.some((c) => c.method === 'Page.printToPDF'));
  });

  it('refuses a page that changed its address during the capture', async () => {
    const { send } = fakeBrowser({ title: 'A', url: 'https://example.com/a' }, await samplePdfBase64(), { title: 'B', url: 'https://evil.example/b' });
    await assert.rejects(capturePage(send, { locale: 'de', now }), PageChangedError);
  });

  it('resets print media when printing fails', async () => {
    const { send, calls } = fakeBrowser({ title: 'T', url: 'https://example.com/' }, new Error('boom'));
    await assert.rejects(capturePage(send, { locale: 'de', now }), /boom/);
    assert.deepEqual(calls.at(-1), { method: 'Emulation.setEmulatedMedia', params: { media: '' } });
  });

  it('rejects a malformed history answer', async () => {
    const send: CdpSend = async () => ({ currentIndex: 3, entries: [] });
    await assert.rejects(capturePage(send, { locale: 'de', now }), /Could not read/);
  });

  it('rejects an empty PDF answer', async () => {
    const { send } = fakeBrowser({ title: 'T', url: 'https://example.com/' }, '');
    await assert.rejects(capturePage(send, { locale: 'de', now }), /no PDF/);
  });
});
