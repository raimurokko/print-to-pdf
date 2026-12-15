/**
 * What: Tests for legal framework profiles: the bundled files, own
 *   profiles, the age warning and the notice.
 * Why: No law is assumed; profiles are data that can grow old. Every
 *   bundled file must pass the same checks as an own profile and fit the
 *   published schema, and every output must say it is no legal advice and
 *   may be out of date.
 * Security/quality: Own profiles cannot pose as bundled ones, and unsafe
 *   sources or unknown fields are refused.
 */
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { BUNDLED_LEGAL_FRAMEWORKS, legalFrameworkAge, LegalFrameworkError, legalFrameworkNotice, legalFrameworkProblems, parseLegalFramework } from '../src/index.ts';
import { checkSchema } from './schema-check.ts';

const folder = new URL('../../../legal-frameworks/', import.meta.url);
const schema = JSON.parse(readFileSync(new URL('../../../schema/legal-framework-v1.schema.json', import.meta.url), 'utf8')) as Record<string, unknown>;
const read = (name: string) => JSON.parse(readFileSync(new URL(name, folder), 'utf8')) as Record<string, unknown>;

describe('bundled legal framework profiles', () => {
  it('are exactly the listed ones, named after their id, valid and fitting the schema', () => {
    const files = readdirSync(folder).filter((f) => f.endsWith('.json')).sort();
    assert.deepEqual(files, [...BUNDLED_LEGAL_FRAMEWORKS].map((id) => `${id}.json`).sort());
    for (const file of files) {
      const json = read(file);
      const profile = parseLegalFramework(json, { bundled: true });
      assert.equal(`${profile.id}.json`, file);
      assert.deepEqual(checkSchema(json, schema), [], file);
      // Bundled profiles only give hints; they suggest no settings.
      assert.equal(profile.suggests, undefined, file);
      // Every bundled profile was checked against its official source.
      assert.equal(profile.checkStatus, 'confirmed', file);
    }
  });
});

describe('own legal framework profiles', () => {
  const own = { ...read('gdpr.json'), id: 'x-my-country', checkStatus: 'unchecked', checkNote: { en: 'Not checked yet.', de: 'Noch nicht geprüft.' }, suggests: { email: 'redact' } };

  it('are accepted with an x- name and checked like bundled ones', () => {
    const p = parseLegalFramework(own);
    assert.deepEqual(p.suggests, { email: 'redact' });
    const marked = parseLegalFramework({ ...own, sources: [{ title: 't', url: 'https://example.org/', browserOnly: true }, { title: 'u', url: 'https://example.org/u', browserOnly: false }] });
    assert.deepEqual(marked.sources.map((s) => s.browserOnly), [true, undefined]);
    assert.deepEqual(checkSchema(own, schema), []);
  });

  it('cannot pose as a bundled profile or carry unsafe data', () => {
    const bad: Array<Record<string, unknown>> = [
      { ...own, id: 'gdpr' },
      { ...own, id: 'none' },
      { ...own, extra: 1 },
      { ...own, sources: [{ title: 't', url: 'http://example.org/' }] },
      { ...own, sources: [] },
      { ...own, sources: [{ title: 't', url: 'https://example.org/', browserOnly: 'yes' }] },
      { ...own, checkedAt: '14.12.2026' },
      { ...own, checkEveryDays: 0 },
      { ...own, checkNote: undefined },
      { ...own, suggests: { email: 'delete' } },
      { ...own, name: { en: 'x' } },
    ];
    for (const json of bad) assert.throws(() => parseLegalFramework(JSON.parse(JSON.stringify(json))), LegalFrameworkError, JSON.stringify(json).slice(0, 80));
    assert.throws(() => parseLegalFramework(own, { bundled: true }), LegalFrameworkError);
  });
});

describe('age and notice', () => {
  const profile = parseLegalFramework(read('lgpd.json'), { bundled: true });

  it('warns when the last check is older than planned', () => {
    assert.deepEqual(legalFrameworkAge(profile, new Date('2027-01-01T00:00:00Z')), { days: 18, stale: false });
    const late = new Date('2027-12-01T00:00:00Z');
    assert.equal(legalFrameworkAge(profile, late).stale, true);
    const notice = legalFrameworkNotice(profile, late);
    assert.match(notice.en, /not legal advice/u);
    assert.match(notice.en, /not every rule can always be up to date/u);
    assert.match(notice.en, /Warning/u);
    assert.match(notice.de, /keine Rechtsberatung/u);
    assert.match(notice.de, /Warnung/u);
  });

  it('names the date and what was not checked', () => {
    const partly = parseLegalFramework({ ...read('popia.json'), id: 'x-partly', checkStatus: 'partly', checkNote: { en: 'Section 7 not read.', de: 'Abschnitt 7 nicht gelesen.' } });
    const notice = legalFrameworkNotice(partly, new Date('2026-12-15T00:00:00Z'));
    assert.match(notice.en, /last checked 2026-12-14/u);
    assert.match(notice.en, /Not fully checked/u);
    assert.doesNotMatch(notice.en, /Warning/u);
  });
});

describe('problems for upkeep', () => {
  it('reports an old check and an incomplete check, and nothing for a fresh, confirmed one', () => {
    const profile = parseLegalFramework(read('gdpr.json'), { bundled: true });
    assert.deepEqual(legalFrameworkProblems(profile, new Date('2026-12-20T00:00:00Z')), []);
    const old = legalFrameworkProblems(profile, new Date('2027-12-20T00:00:00Z'));
    assert.equal(old.length, 1);
    assert.match(old[0] as string, /days ago \(planned: every 180 days\)/u);
    const partly = parseLegalFramework({ ...read('gdpr.json'), id: 'x-p', checkStatus: 'partly', checkNote: { en: 'Article 9 not read.', de: 'Artikel 9 nicht gelesen.' } });
    assert.deepEqual(legalFrameworkProblems(partly, new Date('2026-12-20T00:00:00Z')), ['check status is "partly": Article 9 not read.']);
  });
});
