/**
 * What: Checks that references.json and the constants in the code agree,
 *   and that its dates are well-formed.
 * Why: The file is the public statement of which outside data the tool
 *   uses; it must never say something different from what the code does.
 * Security/quality: Any change to a key, image digest, address or list in
 *   the code without the file (or the other way round) fails here.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { FILTER_LISTS, LIST_BASE_URL } from '../src/adblock.ts';
import { ageInDays, loadReferences, overdue, type Reference } from '../src/references.ts';
import { AI_CRAWLER_FINGERPRINTS, AI_CRAWLERS } from '../src/tdm.ts';
import { DEFAULT_AUTHORITIES } from '../src/timestamp.ts';
import { TIME_SOURCES } from '../src/timesync.ts';
import { LOTL_ANCHOR, LOTL_SIGNER_SHA256, LOTL_URL } from '../src/trustedlist.ts';
import { VERAPDF_IMAGE } from '../src/validate.ts';
import { TOPIC_SCHEMES } from '@print-to-pdf/core';

const refs = loadReferences();
const get = (id: string): Reference => {
  const found = refs.find((r) => r.id === id);
  assert.ok(found, id);
  return found;
};

describe('references.json', () => {
  it('lists the trusted-list anchor exactly as the code uses it', () => {
    const anchor = get('eu-lotl-anchor').value as { publication: string; sha256: string[] };
    assert.equal(`OJ ${anchor.publication.replace(/^OJ /u, '')}`, LOTL_ANCHOR);
    assert.deepEqual(anchor.sha256, [...LOTL_SIGNER_SHA256]);
    assert.equal(get('eu-lotl').source, LOTL_URL);
  });

  it('lists the veraPDF image, time-stamp authorities, time servers and filter lists of the code', () => {
    assert.equal((get('verapdf-image').value as { image: string }).image, VERAPDF_IMAGE);
    assert.deepEqual(get('tsa-default').value, DEFAULT_AUTHORITIES.map((a) => ({ name: a.name, url: a.url })));
    assert.deepEqual(get('time-sources').value, Object.fromEntries(Object.entries(TIME_SOURCES).map(([k, v]) => [k, [...v.hosts]])));
    const filters = get('filter-lists').value as { base: string; lists: string[] };
    assert.equal(filters.base, LIST_BASE_URL);
    assert.deepEqual(filters.lists, [...FILTER_LISTS]);
  });

  it('counts the AI crawlers of the code', () => {
    assert.deepEqual(get('ai-crawlers').value, { named: AI_CRAWLERS.length, fingerprints: AI_CRAWLER_FINGERPRINTS.length });
  });

  it('lists the codes of the GI-TOC topic scheme exactly as the code uses them', () => {
    assert.deepEqual((get('topic-gitoc-oci').value as { codes: string[] }).codes, Object.keys(TOPIC_SCHEMES['gitoc-oci']?.codes ?? {}));
  });

  it('has well-formed dates and check intervals', () => {
    for (const r of refs) {
      for (const d of [r.updatedAt, r.checkedAt, r.asOf, r.validUntil]) {
        if (d !== undefined) assert.match(d, /^\d{4}-\d{2}-\d{2}$/u, `${r.id}: ${d}`);
      }
      assert.ok(r.checkEveryDays > 0, r.id);
    }
  });

  it('reports checks that are long overdue', () => {
    assert.equal(ageInDays('2026-12-01', new Date('2026-12-13T12:00:00Z')), 12);
    const late = overdue(refs, new Date(Date.parse(get('eu-lotl-anchor').checkedAt) + 61 * 86_400_000));
    assert.ok(late.some((r) => r.id === 'eu-lotl-anchor'));
  });
});
