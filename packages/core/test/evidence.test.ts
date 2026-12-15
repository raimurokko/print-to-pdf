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
  addSectionIds, buildEvidenceRecord, buildMarking, buildPdfDocumentInfo, EVIDENCE_SCHEMA, evidenceToJson, localeFromTag, machineTagsOf, sha1Hex, sha256Hex, TOOL_NAME, TOOL_VERSION,
} from '../src/index.ts';
import { checkSchema } from './schema-check.ts';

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
      machineTags: ['tlp:clear', 'admiralty-scale:source-reliability="f"', 'admiralty-scale:information-credibility="6"'],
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

describe('original, assessments, sections and machine tags', () => {
  const schema = JSON.parse(readFileSync(new URL('../../../schema/evidence-v2.schema.json', import.meta.url), 'utf8')) as Record<string, unknown>;
  const wacz = { role: 'wacz' as const, fileName: 'x.wacz', sha256: HASH, sizeBytes: 10 };

  it('says when no original is kept, and fits the schema', () => {
    const record = buildEvidenceRecord(base);
    assert.deepEqual(record.original, { kept: false, reason: 'No web archive (WACZ) was saved.' });
    assert.ok(record.captureEffects?.some((e) => e.effect === 'no-original-kept'));
    assert.deepEqual(checkSchema(JSON.parse(evidenceToJson(record)), schema), []);
  });

  it('names the web archive as original, whether it is the same load, and removed sign-in data', () => {
    const cli = buildEvidenceRecord({ ...base, files: [...base.files, wacz] });
    assert.deepEqual(cli.original, { kept: true, role: 'wacz', sameLoad: true });
    assert.ok(!cli.captureEffects?.some((e) => e.effect === 'no-original-kept'));
    const ext = buildEvidenceRecord({ ...base, source: 'extension', files: [...base.files, wacz], reloadedForArchive: true, webArchive: { answers: 3, skippedAnswers: 0, credentialsRemoved: true, redactedAddresses: 0 } });
    assert.deepEqual(ext.original, { kept: true, role: 'wacz', sameLoad: false });
    assert.ok(ext.captureEffects?.some((e) => e.effect === 'credentials-removed'));
    assert.deepEqual(checkSchema(JSON.parse(evidenceToJson(ext)), schema), []);
  });

  it('keeps third-party assessments apart and checks them', () => {
    const at = '2026-12-15T10:00:00Z';
    const record = buildEvidenceRecord({ ...base, assessments: [{ kind: 'c2pa', tool: ' c2patool 0.9\u0007 ', subject: 'screenshot', result: 'no manifest', at, by: 'tool' }] });
    assert.deepEqual(record.assessments, [{ kind: 'c2pa', tool: 'c2patool 0.9', subject: 'screenshot', result: 'no manifest', at, by: 'tool' }]);
    assert.deepEqual(checkSchema(JSON.parse(evidenceToJson(record)), schema), []);
    const bad = (a: object) => () => buildEvidenceRecord({ ...base, assessments: [{ kind: 'c2pa', tool: 't', subject: 'screenshot', result: 'r', at, by: 'tool', ...a } as never] });
    assert.throws(bad({ kind: 'rumour' }), /kind/u);
    assert.throws(bad({ subject: 'private' }), /subject/u);
    assert.throws(bad({ at: 'yesterday' }), /ISO 8601/u);
    assert.throws(bad({ result: '  ' }), /tool and result/u);
  });

  it('lists article sections and refuses malformed ones', async () => {
    const { sections } = await addSectionIds('## A\n\nText');
    const record = buildEvidenceRecord({ ...base, articleSections: sections });
    assert.deepEqual(record.article?.sections, sections);
    assert.deepEqual(checkSchema(JSON.parse(evidenceToJson(record)), schema), []);
    assert.throws(() => buildEvidenceRecord({ ...base, articleSections: [sections[0]!, sections[0]!] }), /section/u);
    assert.throws(() => buildEvidenceRecord({ ...base, articleSections: [{ ...sections[0]!, id: 'x' }] }), /section/u);
  });

  it('writes TLP and rating as exact MISP machine tags', () => {
    assert.deepEqual(machineTagsOf('TLP:AMBER+STRICT', { sourceReliability: 'B', informationCredibility: 2, assessedBy: 'human' }), [
      'tlp:amber+strict', 'admiralty-scale:source-reliability="b"', 'admiralty-scale:information-credibility="2"',
    ]);
    assert.deepEqual(buildMarking({ tlp: 'TLP:RED' }).machineTags[0], 'tlp:red');
  });
});
