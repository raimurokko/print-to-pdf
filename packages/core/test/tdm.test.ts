/**
 * What: Tests for reading reservations of text and data mining: TDMRep
 *   values, header fields, meta elements, tdmrep.json rules, robots.txt
 *   groups and rules, the summary and the published schema.
 * Why: The result is written into time-stamped evidence and shown before a
 *   language model sees the text; a wrong "not reserved" could mislead
 *   users, a wrong "reserved" could make them drop a lawful analysis.
 * Security/quality: Covers malformed and hostile input (invalid values,
 *   script addresses, regular-expression characters in patterns, comments
 *   and odd line ends) and the order of precedence.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { buildEvidenceRecord } from '../src/evidence.ts';
import { articleMarkdown } from '../src/extract.ts';
import { parseRobots, pathMatches, readTdmrepFile, reservationValue, robotsAllows, robotsFinding, summariseTdm, tdmFromHeaders, tdmFromMetas, tdmLine } from '../src/tdm.ts';
import { checkSchema } from './schema-check.ts';

const SCHEMA = JSON.parse(readFileSync(new URL('../../../schema/evidence-v2.schema.json', import.meta.url), 'utf8')) as Record<string, unknown>;
const AT = '2026-12-13T10:00:00+01:00';

describe('TDMRep values', () => {
  it('accepts only 0 and 1', () => {
    assert.equal(reservationValue(1), 1);
    assert.equal(reservationValue('0'), 0);
    assert.equal(reservationValue(' 1 '), 1);
    for (const bad of [2, '2', 'yes', true, null, undefined, '', '10']) assert.equal(reservationValue(bad), undefined);
  });

  it('reads header fields without case and keeps a web policy only with 1', () => {
    assert.deepEqual(tdmFromHeaders({ 'TDM-Reservation': '1', 'tdm-policy': 'https://example.org/policy.json' }), { reservation: 1, policy: 'https://example.org/policy.json' });
    assert.deepEqual(tdmFromHeaders({ 'tdm-reservation': '0', 'tdm-policy': 'https://example.org/p' }), { reservation: 0 });
    assert.deepEqual(tdmFromHeaders({ 'tdm-reservation': '1', 'tdm-policy': 'javascript:alert(1)' }), { reservation: 1 });
    assert.equal(tdmFromHeaders({ 'tdm-reservation': 'maybe' }), undefined);
    assert.equal(tdmFromHeaders({ 'content-type': 'text/html' }), undefined);
  });

  it('reads meta elements; the first of each name counts', () => {
    assert.deepEqual(
      tdmFromMetas([
        ['tdm-reservation', '1'],
        ['tdm-reservation', '0'],
        ['tdm-policy', 'https://example.org/policy'],
      ]),
      { reservation: 1, policy: 'https://example.org/policy' },
    );
    assert.equal(tdmFromMetas([['description', 'x']]), undefined);
    assert.equal(tdmFromMetas('not a list'), undefined);
  });
});

describe('path patterns', () => {
  it('matches prefixes, wildcards and end marks', () => {
    assert.ok(pathMatches('/', '/news/a'));
    assert.ok(pathMatches('/news/', '/news/a'));
    assert.ok(!pathMatches('/news/', '/new'));
    assert.ok(pathMatches('/*.pdf$', '/docs/a.pdf'));
    assert.ok(!pathMatches('/*.pdf$', '/docs/a.pdf?x=1'));
    assert.ok(pathMatches('/a/*/c', '/a/b/x/c'));
    assert.ok(pathMatches('/exact$', '/exact'));
    assert.ok(!pathMatches('/exact$', '/exactly'));
  });

  it('treats regular-expression characters as text and is case sensitive', () => {
    assert.ok(!pathMatches('/a.c', '/abc'));
    assert.ok(pathMatches('/a.c', '/a.c'));
    assert.ok(pathMatches('/(x)+[y]', '/(x)+[y]z'));
    assert.ok(!pathMatches('/News', '/news'));
    assert.ok(!pathMatches(`/${'*'.repeat(3000)}`, '/a'));
    assert.ok(pathMatches('/a**b', '/axxb'));
    assert.ok(pathMatches('*', '/'));
    assert.ok(pathMatches('/a*b$', '/ab'));
    assert.ok(!pathMatches('/a*ba$', '/aba/x'));
    assert.ok(pathMatches('/a*a$', '/aa'));
    assert.ok(!pathMatches('/aa*a$', '/aa'));
  });

  it('stays fast on hostile patterns', () => {
    const start = performance.now();
    const pattern = `/${'*a'.repeat(400)}*b$`;
    for (let i = 0; i < 200; i += 1) assert.ok(!pathMatches(pattern, `/${'a'.repeat(4000)}`));
    assert.ok(performance.now() - start < 2000);
  });

  it('compares unreserved characters decoded', () => {
    assert.ok(pathMatches('/~user', '/%7Euser'));
    assert.ok(pathMatches('/%7euser', '/~user'));
    assert.ok(!pathMatches('/a%2Fb', '/a/b'));
  });
});

describe('tdmrep.json', () => {
  const file = JSON.stringify([
    { location: '/free/', 'tdm-reservation': 0 },
    { location: '/', 'tdm-reservation': 1, 'tdm-policy': 'https://example.org/policy.json' },
  ]);

  it('uses the first matching rule', () => {
    assert.deepEqual(readTdmrepFile(file, '/free/a'), { claim: { reservation: 0 }, location: '/free/' });
    assert.deepEqual(readTdmrepFile(file, '/news/a'), { claim: { reservation: 1, policy: 'https://example.org/policy.json' }, location: '/' });
  });

  it('leaves the value unset on bad rules and reports bad files', () => {
    assert.deepEqual(readTdmrepFile(JSON.stringify([{ location: '/', 'tdm-reservation': 'yes' }]), '/a'), { location: '/' });
    assert.deepEqual(readTdmrepFile(JSON.stringify([{ 'tdm-reservation': 1 }, null, 5]), '/a'), {});
    assert.deepEqual(readTdmrepFile('{"location":"/"}', '/a'), { error: 'not a JSON array' });
    assert.deepEqual(readTdmrepFile('{bad', '/a'), { error: 'not valid JSON' });
    assert.match(readTdmrepFile('<!DOCTYPE html>', '/a').error ?? '', /HTML page/u);
  });
});

describe('robots.txt', () => {
  const robots = [
    '# comment',
    'User-agent: GPTBot',
    'User-agent: CCBot # trailing comment',
    'Disallow: /',
    '',
    'User-agent: ExampleAIBot',
    'Disallow: /news/',
    'Allow: /news/public/',
    '',
    'User-agent: *',
    'Disallow: /private/',
    'Sitemap: https://example.org/sitemap.xml',
  ].join('\r\n');

  it('groups agents and rules', () => {
    const groups = parseRobots(robots);
    assert.equal(groups.length, 3);
    assert.deepEqual(groups[0]?.agents, ['gptbot', 'ccbot']);
    assert.deepEqual(groups[2]?.rules, [{ allow: false, pattern: '/private/' }]);
    assert.deepEqual(parseRobots('User-agent: a\nCrawl-delay: 5\nUser-agent: b\nDisallow: /')[0]?.agents, ['a', 'b']);
  });

  it('applies own groups before "*", longest rule first, allow on a tie', () => {
    const groups = parseRobots(robots);
    assert.deepEqual(robotsAllows(groups, 'gptbot', '/anything'), { allowed: false, by: 'own' });
    assert.deepEqual(robotsAllows(groups, 'ExampleAIBot', '/news/a'), { allowed: false, by: 'own' });
    assert.deepEqual(robotsAllows(groups, 'ExampleAIBot', '/news/public/a'), { allowed: true, by: 'own' });
    // Its own group does not mention /private/, so "*" does not apply.
    assert.deepEqual(robotsAllows(groups, 'ExampleAIBot', '/private/a'), { allowed: true, by: 'own' });
    assert.deepEqual(robotsAllows(groups, 'OtherBot', '/private/a'), { allowed: false, by: 'all' });
    assert.deepEqual(robotsAllows(parseRobots('User-agent: a\nDisallow: /x\nAllow: /x'), 'a', '/x'), { allowed: true, by: 'own' });
    assert.deepEqual(robotsAllows([], 'a', '/'), { allowed: true, by: 'none' });
  });

  it('names AI crawlers kept away from the page', () => {
    const isAi = (t: string) => ['gptbot', 'ccbot', 'exampleaibot', 'perplexitybot'].includes(t);
    assert.deepEqual(robotsFinding(robots, '/news/a', ['GPTBot', 'PerplexityBot'], isAi), { source: 'robots-txt', agents: ['ccbot', 'exampleaibot', 'gptbot'] });
    assert.deepEqual(robotsFinding(robots, '/private/x', ['PerplexityBot'], isAi), { source: 'robots-txt', agents: ['ccbot', 'gptbot'], allCrawlers: true });
    assert.equal(robotsFinding('User-agent: *\nDisallow:', '/a', ['GPTBot'], isAi), undefined);
    // A file with too much work is refused instead of stalling the capture.
    const huge = `User-agent: *\n${'Disallow: /x*y*z\n'.repeat(9000)}`;
    const many = Array.from({ length: 30 }, (_, i) => `bot${i}`);
    // One large group shared by all, plus an own group each: every crawler
    // has a different set of rules, so the work would multiply.
    const shared = `${many.map((b) => `User-agent: ${b}`).join('\n')}\n${'Disallow: /q*\n'.repeat(9000)}`;
    const own = many.map((b) => `User-agent: ${b}\nDisallow: /z\n`).join('');
    assert.throws(() => robotsFinding(`${shared}${own}`, '/a', many, () => true), RangeError);
    assert.equal(robotsFinding(huge, '/a', ['GPTBot'], isAi), undefined);
    // An empty file or one without rules for AI crawlers gives no finding.
    assert.equal(robotsFinding('', '/a', ['GPTBot'], isAi), undefined);
  });
});

describe('summary', () => {
  it('lets the meta element replace the header and the header the file', () => {
    const t = summariseTdm(
      [
        { source: 'html-meta', reservation: 0 },
        { source: 'tdmrep-file', reservation: 1, location: '/' },
        { source: 'http-header', reservation: 1 },
      ],
      [{ source: 'tdmrep-file', outcome: 'found' }],
      AT,
    );
    assert.deepEqual(t.tdmrep, { reservation: 0, from: 'html-meta' });
    assert.equal(t.status, 'not-reserved');
  });

  it('counts robots.txt as reserved, even against a TDMRep 0', () => {
    const t = summariseTdm([{ source: 'html-meta', reservation: 0 }, { source: 'robots-txt', agents: ['gptbot'] }], [], AT);
    assert.equal(t.status, 'reserved');
  });

  it('separates "nothing found" from "not checked"', () => {
    assert.equal(summariseTdm([], [{ source: 'robots-txt', outcome: 'missing', detail: 'HTTP 404' }], AT).status, 'none-found');
    assert.equal(summariseTdm([], [{ source: 'robots-txt', outcome: 'failed' }, { source: 'tdmrep-file', outcome: 'off' }], AT).status, 'unknown');
    assert.match(tdmLine(summariseTdm([], [{ source: 'html-meta', outcome: 'nothing' }], AT)), /does not mean that mining is allowed/u);
    assert.match(tdmLine(summariseTdm([{ source: 'http-header', reservation: 1 }], [], AT)), /^reserved \(http-header\)/u);
  });

  it('appears in the text version and fits the published schema', () => {
    const tdm = summariseTdm(
      [
        { source: 'tdmrep-file', url: 'https://example.org/.well-known/tdmrep.json', reservation: 1, policy: 'https://example.org/p', location: '/' },
        { source: 'robots-txt', url: 'https://example.org/robots.txt', agents: ['gptbot'], allCrawlers: true },
      ],
      [
        { source: 'tdmrep-file', outcome: 'found' },
        { source: 'robots-txt', outcome: 'found' },
        { source: 'http-header', outcome: 'nothing' },
        { source: 'html-meta', outcome: 'not-available' },
      ],
      AT,
    );
    const record = buildEvidenceRecord({
      id: '2026-12-13_100000_a__ptp',
      url: 'https://example.org/a',
      retrievedAt: new Date('2026-12-13T09:00:00Z'),
      files: [{ role: 'evidence-pdf', fileName: 'a.pdf', sha256: 'b'.repeat(64), sizeBytes: 3 }],
      source: 'cli',
      tdm,
    });
    assert.deepEqual(checkSchema(JSON.parse(JSON.stringify(record)), SCHEMA), []);
    const md = articleMarkdown({ title: 'T', url: 'https://example.org/a', finalUrl: 'https://example.org/a', retrievedAt: AT, tlp: 'TLP:CLEAR', facts: {}, tdm: tdmLine(tdm) }, 'Body');
    assert.match(md, /\ntdm: "reserved \(tdmrep-file, robots-txt\) – the rights holder reserves/u);
  });
});
