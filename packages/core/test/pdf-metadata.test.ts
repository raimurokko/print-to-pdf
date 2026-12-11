/**
 * What: Tests for the incremental-update metadata writer.
 * Why: The written PDF must stay readable by independent PDF software, keep
 *   the browser's bytes unchanged and resist hostile titles.
 * Security/quality: pdf-lib is used here only as an independent reader; it is
 *   a test dependency, not part of the shipped code.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { PDFDocument } from 'pdf-lib';
import { applyPdfMetadata, buildPdfDocumentInfo, pdfTextString, UnsupportedPdfError } from '../src/index.ts';

/** Builds a tiny PDF in the shape the browser writes: classic xref, Info as object 1. */
function browserLikePdf(): Uint8Array {
  const objects = [
    '1 0 obj\n<</Producer (Skia/PDF m158)\n/CreationDate (D:20261211211503+00\'00\')>>\nendobj\n',
    '2 0 obj\n<</Type /Catalog /Pages 3 0 R>>\nendobj\n',
    '3 0 obj\n<</Type /Pages /Kids [4 0 R] /Count 1>>\nendobj\n',
    '4 0 obj\n<</Type /Page /Parent 3 0 R /MediaBox [0 0 595 842]>>\nendobj\n',
  ];
  let body = '%PDF-1.4\n%âã\n';
  const offsets: number[] = [];
  for (const o of objects) {
    offsets.push(Buffer.byteLength(body, 'latin1'));
    body += o;
  }
  const xrefAt = Buffer.byteLength(body, 'latin1');
  body += `xref\n0 5\n0000000000 65535 f \n${offsets.map((o) => `${String(o).padStart(10, '0')} 00000 n \n`).join('')}`;
  body += `trailer\n<</Size 5\n/Root 2 0 R\n/Info 1 0 R>>\nstartxref\n${xrefAt}\n%%EOF`;
  return new Uint8Array(Buffer.from(body, 'latin1'));
}

const info = (title: string) =>
  buildPdfDocumentInfo({ url: 'https://example.com/a?b=1', title, retrievedAt: new Date('2026-12-11T21:15:03Z'), offsetMinutes: 60 });

describe('applyPdfMetadata', () => {
  it('appends an update readable by an independent parser', async () => {
    const original = browserLikePdf();
    const out = applyPdfMetadata(original, info('Datenleck in München'));
    const doc = await PDFDocument.load(out, { updateMetadata: false });
    assert.equal(doc.getTitle(), 'Datenleck in München');
    assert.equal(doc.getSubject(), 'https://example.com/a?b=1');
    assert.equal(doc.getProducer(), 'Skia/PDF m158');
    assert.match(doc.getCreator() ?? '', /^print-to-pdf /);
    assert.equal(doc.getCreationDate()?.toISOString(), '2026-12-11T21:15:03.000Z');
    assert.equal(doc.getPageCount(), 1);
  });

  it('keeps the browser bytes as an unchanged prefix', () => {
    const original = browserLikePdf();
    const out = applyPdfMetadata(original, info('T'));
    assert.deepEqual(out.subarray(0, original.length), original);
    assert.ok(out.length > original.length);
  });

  it('reuses the Info object number and points back to the old xref', () => {
    const text = Buffer.from(applyPdfMetadata(browserLikePdf(), info('T'))).toString('latin1');
    const tail = text.slice(text.lastIndexOf('trailer'));
    assert.match(tail, /\/Size 5 \/Root 2 0 R \/Info 1 0 R \/Prev \d+>>/);
  });

  it('cannot be broken by hostile titles', async () => {
    const hostile = 'x) /Author (evil) >> endobj 9 0 obj << /JS (app.alert(1))';
    const out = applyPdfMetadata(browserLikePdf(), info(hostile));
    const doc = await PDFDocument.load(out, { updateMetadata: false });
    assert.equal(doc.getTitle(), hostile);
    assert.equal(doc.getAuthor(), undefined);
    assert.ok(!Buffer.from(out).toString('latin1').includes('app.alert'));
  });

  it('can be applied twice', async () => {
    const once = applyPdfMetadata(browserLikePdf(), info('Erst'));
    const twice = applyPdfMetadata(once, info('Zweit'));
    const doc = await PDFDocument.load(twice, { updateMetadata: false });
    assert.equal(doc.getTitle(), 'Zweit');
  });

  it('rejects cross-reference streams and non-PDF input', async () => {
    const doc = await PDFDocument.create();
    doc.addPage();
    const withStreams = await doc.save({ useObjectStreams: true });
    assert.throws(() => applyPdfMetadata(withStreams, info('T')), UnsupportedPdfError);
    assert.throws(() => applyPdfMetadata(new TextEncoder().encode('hello'), info('T')), UnsupportedPdfError);
  });
});

describe('pdfTextString', () => {
  it('writes UTF-16BE hex with byte order mark', () => {
    assert.equal(pdfTextString('Aü'), '<FEFF004100FC>');
  });
});
