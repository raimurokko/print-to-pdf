/**
 * What: Tests for the evidence record, PDF document information, checksum,
 *   language selection and version constant.
 * Why: Later tools rely on the record's fields and formats; they must stay
 *   stable and valid.
 * Security/quality: Checks that bad input is rejected and that login data
 *   never reaches a record.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import {
  buildEvidenceRecord, buildPdfDocumentInfo, EVIDENCE_SCHEMA, evidenceToJson, localeFromTag, sha1Hex, sha256Hex, TOOL_NAME, TOOL_VERSION,
} from '../src/index.ts';

const HASH = 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855';
const base = {
  url: 'https://www.heise.de/news/x-11558144.html',
  finalUrl: 'https://www.heise.de/news/x-11558144.html?seite=all',
  title: ' Titel\nmit Umbruch ',
  retrievedAt: new Date('2026-12-11T21:15:03Z'),
  offsetMinutes: 60,
  id: '2026-12-11_221503_x__ptp',
  files: [{ role: 'evidence-pdf' as const, fileName: 'x.pdf', sha256: HASH, sizeBytes: 1234 }],
  source: 'cli' as const,
};
const withPdf = (file: Partial<(typeof base.files)[number]>) => ({ ...base, files: [{ ...base.files[0]!, ...file }] });

describe('sha256Hex', () => {
  it('hashes empty input', async () => assert.equal(await sha256Hex(new Uint8Array()), HASH.toLowerCase()));
  it('hashes "abc"', async () => {
    assert.equal(
      await sha256Hex(new TextEncoder().encode('abc')),
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });
  it('accepts a Node buffer', async () => assert.equal(await sha256Hex(Buffer.from('')), HASH.toLowerCase()));
});

describe('sha1Hex', () => {
  it('hashes empty input and "abc" (FIPS 180 test values)', async () => {
    assert.equal(await sha1Hex(new Uint8Array()), 'da39a3ee5e6b4b0d3255bfef95601890afd80709');
    assert.equal(await sha1Hex(new TextEncoder().encode('abc')), 'a9993e364706816aba3e25717850c26c9cd0d89d');
  });
  it('is kept next to SHA-256 in lower case, and checked', () => {
    const record = buildEvidenceRecord(withPdf({ sha1: 'A9993E364706816ABA3E25717850C26C9CD0D89D' } as never));
    assert.equal((record.files[0] as { sha1?: string }).sha1, 'a9993e364706816aba3e25717850c26c9cd0d89d');
    assert.equal(record.files[0]?.sha256, HASH.toLowerCase());
    assert.equal('sha1' in (buildEvidenceRecord(base).files[0] as object), false);
    for (const bad of ['a9993e', 'z'.repeat(40), 'a'.repeat(64)]) assert.throws(() => buildEvidenceRecord(withPdf({ sha1: bad } as never)), TypeError);
  });
});

describe('buildEvidenceRecord', () => {
  const record = buildEvidenceRecord(base);
  it('has schema, version and all fields', () => {
    assert.equal(record.schema, EVIDENCE_SCHEMA);
    assert.equal(record.schemaVersion, 2);
    assert.equal(record.id, base.id);
    assert.equal(record.url, base.url);
    assert.equal(record.finalUrl, base.finalUrl);
    assert.equal(record.redirected, true);
    assert.equal(record.title, 'Titel mit Umbruch');
    assert.deepEqual(record.retrieval, { retrievedAt: '2026-12-11T22:15:03+01:00', clock: { method: 'system' } });
    assert.deepEqual(record.files, [
      {
        role: 'evidence-pdf', fileName: 'x.pdf', sha256: HASH.toLowerCase(), sizeBytes: 1234, mediaType: 'application/pdf',
        origin: 'derived', method: "Browser print rendering (the page's print style, no backgrounds, header and footer added), completed as PDF/A",
      },
    ]);
    assert.match(record.captureId, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u);
    assert.equal(record.kind, 'page');
    assert.deepEqual(record.print, { media: 'print', printBackground: false, paper: 'A4' });
    assert.deepEqual(record.marking, {
      tlp: 'TLP:CLEAR',
      rating: { sourceReliability: 'F', informationCredibility: 6, assessedBy: 'tool' },
      contentTrust: 'untrusted-external',
      rights: 'Third-party content; rights remain with the publisher; for internal analysis only.',
    });
    assert.deepEqual(record.tool, { name: TOOL_NAME, version: TOOL_VERSION, source: 'cli' });
  });
  it('uses url as finalUrl when no redirect is given', () => {
    const { finalUrl: _ignored, ...withoutRedirect } = base;
    const r = buildEvidenceRecord(withoutRedirect);
    assert.equal(r.finalUrl, base.url);
    assert.equal(r.redirected, false);
  });
  it('removes login data from URLs', () => {
    const r = buildEvidenceRecord({ ...base, url: 'https://me:pw@example.com/a', finalUrl: 'https://me:pw@example.com/b' });
    assert.equal(r.url, 'https://example.com/a');
    assert.equal(r.finalUrl, 'https://example.com/b');
  });
  it('round-trips through JSON', () => {
    const json = evidenceToJson(record);
    assert.ok(json.endsWith('}\n'));
    assert.deepEqual(JSON.parse(json), JSON.parse(JSON.stringify(record)));
  });
  it('is frozen', () => assert.ok(Object.isFrozen(record) && Object.isFrozen(record.files) && Object.isFrozen(record.marking)));
  it('takes TLP, rating and clock from the caller', () => {
    const r = buildEvidenceRecord({
      ...base,
      tlp: 'TLP:AMBER',
      rating: { sourceReliability: 'B', informationCredibility: 2, assessedBy: 'human' },
      clock: { method: 'nts', server: 'ptbtime1.ptb.de', offsetMs: -12, roundTripMs: 30 },
    });
    assert.equal(r.marking.tlp, 'TLP:AMBER');
    assert.equal(r.marking.rating.sourceReliability, 'B');
    assert.equal(r.retrieval.clock.method, 'nts');
  });
  it('rejects invalid input', () => {
    assert.throws(() => buildEvidenceRecord({ ...base, url: 'file:///x' }), TypeError);
    assert.throws(() => buildEvidenceRecord({ ...base, finalUrl: 'javascript:1' }), TypeError);
    assert.throws(() => buildEvidenceRecord(withPdf({ sha256: 'abc' })), TypeError);
    assert.throws(() => buildEvidenceRecord(withPdf({ sha256: 'g'.repeat(64) })), TypeError);
    assert.throws(() => buildEvidenceRecord(withPdf({ sizeBytes: -1 })), TypeError);
    assert.throws(() => buildEvidenceRecord(withPdf({ sizeBytes: 1.5 })), TypeError);
    assert.throws(() => buildEvidenceRecord(withPdf({ fileName: '../x.pdf' })), TypeError);
    assert.throws(() => buildEvidenceRecord(withPdf({ fileName: '' })), TypeError);
    assert.throws(() => buildEvidenceRecord({ ...base, files: [] }), TypeError);
  });
});

describe('adBlocking note', () => {
  it('is omitted when not given', () => assert.equal('adBlocking' in buildEvidenceRecord(base), false));
  it('records filter lists and counts', () => {
    const r = buildEvidenceRecord({
      ...base,
      adBlocking: { mode: 'filter-lists', lists: ['easylist/easylist.txt'], listsFetchedAt: '2026-12-12T10:00:00+01:00', blockedRequests: 42, hiddenElements: true },
    });
    assert.deepEqual(r.adBlocking, {
      mode: 'filter-lists', lists: ['easylist/easylist.txt'], listsFetchedAt: '2026-12-12T10:00:00+01:00', blockedRequests: 42, hiddenElements: true,
    });
    assert.ok(Object.isFrozen(r.adBlocking));
  });
  it('records off, browser and unavailable', () => {
    assert.deepEqual(buildEvidenceRecord({ ...base, adBlocking: { mode: 'off' } }).adBlocking, { mode: 'off' });
    assert.deepEqual(buildEvidenceRecord({ ...base, adBlocking: { mode: 'browser' } }).adBlocking, { mode: 'browser' });
    assert.deepEqual(buildEvidenceRecord({ ...base, adBlocking: { mode: 'unavailable', reason: 'offline\n' } }).adBlocking, { mode: 'unavailable', reason: 'offline' });
  });
  it('rejects bad values', () => {
    const bad = { mode: 'filter-lists', lists: [], listsFetchedAt: 'x', blockedRequests: -1, hiddenElements: false } as const;
    assert.throws(() => buildEvidenceRecord({ ...base, adBlocking: bad }), TypeError);
    assert.throws(() => buildEvidenceRecord({ ...base, adBlocking: { mode: 'magic' } as never }), TypeError);
  });
});

describe('buildPdfDocumentInfo', () => {
  const info = buildPdfDocumentInfo({ url: 'https://u:p@example.com/a', title: 'Titel', retrievedAt: base.retrievedAt, offsetMinutes: 60 });
  it('sets title, subject = URL and creation date', () => {
    assert.equal(info.title, 'Titel');
    assert.equal(info.subject, 'https://example.com/a');
    assert.equal(info.creationDate.toISOString(), '2026-12-11T21:15:03.000Z');
    assert.equal(info.creationDatePdf, "D:20261211221503+01'00'");
    assert.equal(info.creator, `${TOOL_NAME} ${TOOL_VERSION}`);
    assert.deepEqual(info.keywords, ['https://example.com/a', '2026-12-11T22:15:03+01:00']);
  });
  it('rejects non-web URLs', () => {
    assert.throws(() => buildPdfDocumentInfo({ url: 'data:text/html,x', retrievedAt: new Date() }), TypeError);
  });
});

describe('localeFromTag and version', () => {
  it('detects English tags', () => {
    for (const tag of ['en', 'en-US', 'EN_us.UTF-8', 'en@euro']) assert.equal(localeFromTag(tag), 'en');
  });
  it('defaults to German', () => {
    for (const tag of [undefined, '', 'de-DE', 'eng', 'fr']) assert.equal(localeFromTag(tag), 'de');
  });
  it('keeps the version in step with the repository package.json', () => {
    const pkg = JSON.parse(readFileSync(new URL('../../../package.json', import.meta.url), 'utf8')) as { name: string; version: string };
    assert.equal(TOOL_VERSION, pkg.version);
    assert.equal(TOOL_NAME, pkg.name);
  });
});
