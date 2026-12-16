/**
 * What: Tests for selectors, search input and the case report page.
 * Why: User input must never become query syntax, identifiers must be
 *   recognised in every common spelling, and the report must escape all
 *   text from pages and cases.
 * Security/quality: Covers hostile input (query operators, quotes, control
 *   and bidi characters, HTML) and checks the published selectors schema.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import {
  addSelectors,
  caseReportHtml,
  classifySelector,
  displaySelector,
  ftsQuery,
  MARK_END,
  MARK_START,
  parseSearchQuery,
  parseSelectorsFile,
  removeSelectors,
  SelectorError,
  selectorQuery,
  selectorsToJson,
  strictestTlp,
  type CaseReportInput,
} from '../src/index.ts';
import { checkSchema } from './schema-check.ts';

const schema = JSON.parse(readFileSync(new URL('../../../schema/case-selectors-v1.schema.json', import.meta.url), 'utf8')) as Record<string, unknown>;

describe('selectors', () => {
  it('recognises identifiers in plain, defanged and link form', () => {
    assert.deepEqual(classifySelector('cve-2024-3094'), { value: 'CVE-2024-3094', kind: 'cve' });
    assert.deepEqual(classifySelector('evil[.]example'), { value: 'evil.example', kind: 'domain' });
    assert.deepEqual(classifySelector('hxxps://Evil[.]example/'), { value: 'evil.example', kind: 'domain' });
    assert.deepEqual(classifySelector('203.0.113[.]7'), { value: '203.0.113.7', kind: 'ip' });
    assert.deepEqual(classifySelector('T1566.001'), { value: 'T1566.001', kind: 'attack' });
    assert.equal(classifySelector('E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855').kind, 'hash');
    assert.deepEqual(classifySelector('  Hafen   Nord '), { value: 'Hafen Nord', kind: 'term' });
    assert.equal(classifySelector('report.pdf').kind, 'term');
    assert.equal(displaySelector({ value: 'evil.example', kind: 'domain' }), 'evil[.]example');
  });

  it('refuses empty, over-long and control-character values', () => {
    for (const bad of ['', '   ', '---', 'a'.repeat(201), 'evil\u202Efdp', 'tab\there']) {
      assert.throws(() => classifySelector(bad), SelectorError, JSON.stringify(bad));
    }
  });

  it('adds without duplicates in any spelling and removes by fixed form', () => {
    const { selectors, added } = addSelectors([], ['evil.example', 'EVIL[.]example', 'Müller', 'müller'], '2026-12-14T10:00:00+01:00');
    assert.equal(added.length, 2);
    const r = removeSelectors(selectors, ['evil[.]example', 'unknown']);
    assert.deepEqual(r.selectors.map((s) => s.value), ['Müller']);
    assert.deepEqual(r.unknown, ['unknown']);
  });

  it('writes a file that fits the schema and reads it back only for its case', () => {
    const { selectors } = addSelectors([], ['CVE-2024-3094', 'Hafen*'], '2026-12-14T10:00:00+01:00');
    const json = selectorsToJson({ schema: 'print-to-pdf/case-selectors', schemaVersion: 1, caseId: 'c1', selectors });
    assert.deepEqual(checkSchema(JSON.parse(json), schema), []);
    assert.equal(parseSelectorsFile(json, 'c1').selectors.length, 2);
    assert.throws(() => parseSelectorsFile(json, 'other'), SelectorError);
    assert.throws(() => parseSelectorsFile('{"schema":"print-to-pdf/case-selectors","schemaVersion":1,"caseId":"c1","selectors":[{"value":"x","kind":"evil","addedAt":""}]}', 'c1'), SelectorError);
  });
});

describe('search input', () => {
  it('quotes every part, so query operators are searched as text', () => {
    assert.equal(ftsQuery(parseSearchQuery('hafen nord')), '"hafen" "nord"');
    assert.equal(ftsQuery(parseSearchQuery('"Hafen Nord" bericht*')), '"Hafen Nord" "bericht"*');
    assert.equal(ftsQuery(parseSearchQuery('a OR b NOT c')), '"a" "OR" "b" "NOT" "c"');
    assert.equal(ftsQuery(parseSearchQuery('title:x NEAR(y)')), '"title:x" "NEAR(y)"');
    assert.equal(ftsQuery(parseSearchQuery('say "he said ""hi"""')), '"say" "he said" "hi"');
    assert.equal(ftsQuery(parseSearchQuery('evil[.]example')), '"evil.example"');
  });

  it('refuses empty, control-character and over-long input', () => {
    for (const bad of ['', '  ', '" "', '***', 'x\u0007', 'x'.repeat(501), Array.from({ length: 33 }, (_, i) => `w${i}`).join(' ')]) {
      assert.throws(() => parseSearchQuery(bad), SelectorError, JSON.stringify(bad));
    }
  });

  it('builds one phrase per selector, with a prefix star only for terms', () => {
    assert.equal(selectorQuery({ value: 'Straßensperr*', kind: 'term' }), '"Straßensperr"*');
    assert.equal(selectorQuery({ value: 'evil.example', kind: 'domain' }), '"evil.example"');
    assert.equal(selectorQuery({ value: 'say "x"', kind: 'term' }), '"say ""x"""');
  });
});

describe('case report page', () => {
  const input = (over: Partial<CaseReportInput> = {}): CaseReportInput => ({
    locale: 'en',
    createdAt: '2026-12-14T10:00:00+01:00',
    tool: 'print-to-pdf 0.0.0',
    caseId: 'c1',
    caseTitle: 'Port <North>',
    caseCreatedAt: '2026-12-13T10:00:00+01:00',
    check: { ok: true, members: 1, events: 2, root: 'ab', stampsValid: 2, stampsInvalid: 0, problems: [] },
    captures: [{ folder: 'f__ptp', title: `<img src=x onerror=alert(1)> ${MARK_START}Hafen${MARK_END}`, url: 'https://example.com/"x"', retrievedAt: '2026-12-13T10:00:01+01:00', tlp: 'TLP:GREEN', manifestSha256: 'a'.repeat(64), timestampedAt: '2026-12-13T10:00:02+01:00', qualified: 'verified-by-trusted-list', selectors: ['evil[.]example'] }],
    selectors: [{ value: 'evil.example', kind: 'domain', addedAt: '2026-12-14T09:00:00+01:00', rows: [1] }],
    events: [{ seq: 1, at: '2026-12-13T10:00:00+01:00', action: 'opened', members: 0, stamped: true }, { seq: 2, at: '2026-12-13T10:00:01+01:00', action: 'note', note: '<script>x</script>', members: 1, stamped: false }],
    skipped: [],
    ...over,
  });

  it('escapes page and case text and marks hits only where the tool put markers', () => {
    const html = caseReportHtml(input());
    assert.ok(!html.includes('<img'), 'page HTML escaped');
    assert.ok(!html.includes('<script>'), 'note escaped');
    assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt; <mark>Hafen</mark>'));
    assert.ok(html.includes('Port &lt;North&gt;'));
    assert.ok(html.includes("default-src 'none'"), 'no loading, no scripts');
    assert.ok(html.includes('evil[.]example'), 'domains defanged');
    assert.ok(html.includes('qualified (checked with the EU trusted list)'));
    assert.ok(!/<(strong|em)\b/u.test(html), 'no structure types unknown to PDF 1.7');
  });

  it('names custody events in plain words, with escaped recipient and place', () => {
    const events = [{ seq: 3, at: '2026-12-15T10:00:00+01:00', action: 'handed-over', actor: 'Kim', target: 'Lab <B>', location: 'Room "2"', members: 1, stamped: true }, { seq: 4, at: '2026-12-15T11:00:00+01:00', action: 'role-assigned', actor: 'Sam', performerRole: 'custodian', members: 1, stamped: false }, { seq: 5, at: '2026-12-15T12:00:00+01:00', action: 'received', actor: 'Lab', answers: 3, members: 1, stamped: false }, { seq: 6, at: '2026-12-15T12:30:00+01:00', action: 'custody', folder: 'x__ptp', members: 1, stamped: false }];
    const en = caseReportHtml(input({ events }));
    assert.ok(en.includes('handed over') && en.includes('role assigned') && en.includes('Sam'));
    assert.ok(en.includes('answers hand-over #3') && en.includes('x__ptp'), 'receipt names its hand-over, custody row its capture');
    assert.ok(en.includes('to: Lab &lt;B&gt;') && en.includes('place: Room &quot;2&quot;'));
    const de = caseReportHtml(input({ locale: 'de', events }));
    assert.ok(de.includes('übergeben') && de.includes('an: Lab &lt;B&gt;') && de.includes('Ort: Room'));
  });

  it('names device events with the device, the reason and the owner', () => {
    const events = [{ seq: 2, at: '2026-12-16T10:00:00+01:00', action: 'device-added', device: 'Phone A (ptp-dfp1-abcd)', owner: 'Team <B>', members: 0, stamped: true }, { seq: 3, at: '2026-12-16T11:00:00+01:00', action: 'device-revoked', device: 'Phone A (ptp-dfp1-abcd)', reason: 'lost', members: 0, stamped: true }];
    const de = caseReportHtml(input({ locale: 'de', events }));
    assert.ok(de.includes('Gerät aufgenommen') && de.includes('Gerät gesperrt') && de.includes('(verloren)'));
    assert.ok(de.includes('gehört: Team &lt;B&gt;') && !de.includes('an: Team'), 'the owner is not shown as a recipient');
    const en = caseReportHtml(input({ events }));
    assert.ok(en.includes('device registered') && en.includes('device: Phone A (ptp-dfp1-abcd)') && en.includes('(lost)'));
  });

  it('carries the strictest marking and shows failed checks', () => {
    assert.equal(strictestTlp(['TLP:CLEAR', 'TLP:AMBER+STRICT', 'TLP:GREEN']), 'TLP:AMBER+STRICT');
    assert.equal(strictestTlp([]), 'TLP:CLEAR');
    const html = caseReportHtml(input({ locale: 'de', check: { ok: false, members: 1, events: 2, stampsValid: 0, stampsInvalid: 1, problems: ['x__ptp: Manifest geändert'] } }));
    assert.ok(html.includes('NICHT bestanden'));
    assert.ok(html.includes('x__ptp: Manifest geändert'));
    assert.ok(html.includes('lang="de"'));
  });
});
