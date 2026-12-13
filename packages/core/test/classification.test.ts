/**
 * What: Tests for topics and tags: the schemes, their checks, duplicates,
 *   limits, and how they appear in the record, the text version and the
 *   index line.
 * Why: Topics make captures findable and exchangeable; a wrong or
 *   malformed value must be refused, never silently changed.
 * Security/quality: Covers injection attempts into JSON, front matter and
 *   the index.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { indexLine } from '../src/bundle.ts';
import { parseTag, parseTopic, TOPIC_SCHEMES, uniqueTags, uniqueTopics } from '../src/classification.ts';
import { buildEvidenceRecord } from '../src/evidence.ts';
import { articleMarkdown } from '../src/extract.ts';
import { checkSchema } from './schema-check.ts';

const SCHEMA = JSON.parse(readFileSync(new URL('../../../schema/evidence-v2.schema.json', import.meta.url), 'utf8')) as Record<string, unknown>;

describe('topics', () => {
  it('reads codes of the fixed lists with their labels', () => {
    assert.deepEqual(parseTopic('gitoc-oci:human-trafficking'), { scheme: 'gitoc-oci', code: 'human-trafficking', label: 'Human trafficking' });
    assert.deepEqual(parseTopic('PTP-TOPIC:Drones'), { scheme: 'ptp-topic', code: 'drones', label: 'Drones' });
    assert.equal(Object.keys(TOPIC_SCHEMES['gitoc-oci']?.codes ?? {}).length, 15);
  });

  it('checks ATT&CK and DISARM by pattern', () => {
    assert.deepEqual(parseTopic('mitre-attack:t1566.001'), { scheme: 'mitre-attack', code: 'T1566.001' });
    assert.deepEqual(parseTopic('mitre-attack:G0007'), { scheme: 'mitre-attack', code: 'G0007' });
    assert.deepEqual(parseTopic('disarm:TA06'), { scheme: 'disarm', code: 'TA06' });
    assert.equal(parseTopic('mitre-attack:T15'), undefined);
  });

  it('accepts own lists only with the x- prefix and plain codes', () => {
    assert.deepEqual(parseTopic('x-team:case-42'), { scheme: 'x-team', code: 'case-42' });
    for (const bad of ['team:case', 'x-:a', 'x-team:', 'x-team:a b', 'x-team:"a"', 'gitoc-oci:drones', 'nocolon', ':x']) {
      assert.equal(parseTopic(bad), undefined, bad);
    }
  });

  it('keeps tags plain and short', () => {
    assert.equal(parseTag('  Sahel 2026 '), 'Sahel 2026');
    assert.equal(parseTag('Café_é-1'), 'Café_é-1');
    for (const bad of ['', ' ', '-x', 'a\nb', 'a"b', 'x'.repeat(65), '#tag']) assert.equal(parseTag(bad), undefined, JSON.stringify(bad));
  });

  it('drops duplicates and caps the number', () => {
    const many = Array.from({ length: 30 }, (_, i) => ({ scheme: 'x-t', code: `c${i}` }));
    assert.equal(uniqueTopics([...many, many[0] as { scheme: string; code: string }]).length, 20);
    assert.deepEqual(uniqueTags(['A', 'a', 'B']), ['A', 'B']);
  });
});

describe('topics in the outputs', () => {
  const topics = [parseTopic('gitoc-oci:arms-trafficking'), parseTopic('ptp-topic:drones')].filter((t) => t !== undefined);

  it('appear in the record and fit the schema', () => {
    const record = buildEvidenceRecord({
      id: '2026-12-13_100000_a__ptp',
      url: 'https://example.org/',
      retrievedAt: new Date('2026-12-13T09:00:00Z'),
      files: [{ role: 'evidence-pdf', fileName: 'a.pdf', sha256: 'b'.repeat(64), sizeBytes: 3 }],
      source: 'cli',
      topics: [...topics, ...topics],
      tags: ['Sahel', 'sahel'],
    });
    assert.equal(record.topics?.length, 2);
    assert.deepEqual(record.tags, ['Sahel']);
    assert.deepEqual(checkSchema(JSON.parse(JSON.stringify(record)), SCHEMA), []);
  });

  it('appear in the front matter as JSON strings and in the index line', () => {
    const md = articleMarkdown({ title: 'T', url: 'https://example.org/', finalUrl: 'https://example.org/', retrievedAt: 'x', tlp: 'TLP:CLEAR', facts: {}, topics, tags: ['Sahel'] }, 'body');
    assert.match(md, /^topics: \["gitoc-oci:arms-trafficking", "ptp-topic:drones"\]$/mu);
    assert.match(md, /^tags: \["Sahel"\]$/mu);
    const line = indexLine({ id: 'i', retrievedAt: 'r', url: 'u', title: 't', tlp: 'TLP:CLEAR', topics: ['ptp-topic:drones'], tags: ['Sahel'] });
    assert.deepEqual(JSON.parse(line).topics, ['ptp-topic:drones']);
  });
});
