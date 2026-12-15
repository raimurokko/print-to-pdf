/**
 * What: Checks that records and manifests written by the code fit the
 *   published JSON schemas.
 * Why: Other programs rely on the schemas; code and schema must not drift.
 * Security/quality: Uses records with every optional part filled in, so
 *   each field the code can write is covered.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { buildEvidenceRecord, buildManifest, FILE_ROLES } from '../src/index.ts';
import { checkSchema } from './schema-check.ts';

const schema = (name: string) => JSON.parse(readFileSync(new URL(`../../../schema/${name}.schema.json`, import.meta.url), 'utf8')) as Record<string, unknown>;
const sha = 'a'.repeat(64);

describe('published schemas', () => {
  it('fit a full evidence record', () => {
    const record = buildEvidenceRecord({
      id: '2026-12-12_103015_a__ptp',
      url: 'https://example.org/a',
      finalUrl: 'https://example.org/b',
      title: 'A',
      retrievedAt: new Date('2026-12-12T09:30:15Z'),
      offsetMinutes: 60,
      clock: { method: 'nts', server: 'ptbtime1.ptb.de', offsetMs: -2.2, roundTripMs: 37.5, note: 'x' },
      files: [
        { role: 'evidence-pdf', fileName: 'a.pdf', sha256: sha, sha1: 'b'.repeat(40), sizeBytes: 3, pdfa: { target: '2u', validated: true, validator: 'veraPDF 1.30.4', result: 'pass' } },
        { role: 'article-markdown', fileName: 'a.md', sha256: sha, sizeBytes: 3, derived: true },
        { role: 'mhtml', fileName: 'a.mhtml', sha256: sha, sizeBytes: 3 },
        { role: 'screenshot', fileName: 'a.png', sha256: sha, sizeBytes: 3 },
        { role: 'wacz', fileName: 'a.wacz', sha256: sha, sizeBytes: 3 },
      ],
      source: 'extension',
      adBlocking: { mode: 'filter-lists', lists: ['x'], listsFetchedAt: '2026-12-12T00:00:00+01:00', blockedRequests: 1, hiddenElements: true },
      tlp: 'TLP:AMBER',
      rating: { sourceReliability: 'B', informationCredibility: 2, assessedBy: 'human' },
      privateViewCapture: true,
      reloadedForArchive: true,
      webArchive: { answers: 3, skippedAnswers: 1, credentialsRemoved: true, redactedAddresses: 1 },
      page: {
        published: { value: '2026-12-11T15:11:47+01:00', origin: 'json-ld' },
        modified: { value: '2026-12-11', origin: 'meta:article:modified_time' },
        authors: ['A'], publisher: 'P', section: 'S', language: 'de', canonicalUrl: 'https://example.org/b', description: 'D', keywords: ['k'],
        links: [{ href: 'https://example.org/c', text: 'c' }, { href: 'https://example.org/d' }],
        identifiers: { cve: ['CVE-2026-1234'], cwe: ['CWE-79'], attack: ['T1059'], hashes: [sha], ips: ['1[.]2[.]3[.]4'], domains: ['a[.]b'] },
        note: 'n',
      },
    });
    assert.deepEqual(checkSchema(JSON.parse(JSON.stringify(record)), schema('evidence-v2')), []);
  });

  it('fit a manifest, with and without the opt-in marker', () => {
    const files = [{ path: 'a.pdf', sha256: sha, sizeBytes: 3, mediaType: 'application/pdf', role: 'evidence-pdf' as const, pdfa: { target: '2u' as const, validated: false } }];
    for (const privateViewCapture of [false, true]) {
      const m = buildManifest({ id: '2026-12-12_103015_a__ptp', createdAt: new Date(), offsetMinutes: 60, tlp: 'TLP:CLEAR', files, privateViewCapture });
      assert.deepEqual(checkSchema(JSON.parse(JSON.stringify(m)), schema('manifest-v1')), []);
    }
  });

  it('list exactly the file roles of the code, so tools can pick files by role', () => {
    const files = (schema('manifest-v1')['properties'] as Record<string, { items: { properties: { role: { enum: string[] } } } }>)['files'];
    assert.deepEqual([...(files?.items.properties.role.enum ?? [])].sort(), [...FILE_ROLES].sort());
    // Assessments name the file they are about by the same roles.
    const assessments = (schema('evidence-v2')['properties'] as Record<string, { items: { properties: { subject: { enum: string[] } } } }>)['assessments'];
    assert.deepEqual([...(assessments?.items.properties.subject.enum ?? [])].sort(), [...FILE_ROLES].sort());
    const m = buildManifest({ id: '2026-12-12_103015_a__ptp', createdAt: new Date(), offsetMinutes: 60, tlp: 'TLP:CLEAR', files: [{ path: 'a.pdf', sha256: sha, sizeBytes: 3, mediaType: 'application/pdf', role: 'evidence-pdf' }] });
    const unknownRole = JSON.parse(JSON.stringify(m)) as { files: { role: string }[] };
    (unknownRole.files[0] as { role: string }).role = 'something-else';
    assert.notDeepEqual(checkSchema(unknownRole, schema('manifest-v1')), []);
  });

  it('are checked strictly (the checker itself finds problems)', () => {
    assert.notDeepEqual(checkSchema({ schema: 'x' }, schema('manifest-v1')), []);
  });
});
