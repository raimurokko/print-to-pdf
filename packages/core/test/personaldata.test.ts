/**
 * What: Tests for the personal data filter of exports and the record of a
 *   choice.
 * Why: The filter protects people who have nothing to do with a case; it
 *   must find likely contacts, black them out as set, and never treat an
 *   open question as "keep".
 * Security/quality: Includes texts that look like phone numbers but are
 *   not (dates, versions, addresses), and a check against the schema.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import {
  buildPersonalDataChoice, decidedPolicy, exportCollector, exportUrl, findPersonalData, levelProfile, openQuestions, parsePersonalDataSetting, redactPersonalData, resolvePersonalDataPolicy,
} from '../src/index.ts';
import { checkSchema } from './schema-check.ts';

const schema = (name: string) => JSON.parse(readFileSync(new URL(`../../../schema/${name}.schema.json`, import.meta.url), 'utf8')) as Record<string, unknown>;
const all = (a: 'keep' | 'redact') => ({ email: a, phone: a, identifiers: a, mentions: a, collector: a, 'url-secrets': a });

describe('personal data setting', () => {
  it('reads the short and the long form and refuses unknown words', () => {
    assert.deepEqual(parsePersonalDataSetting('Redact'), all('redact'));
    assert.deepEqual(parsePersonalDataSetting('email=redact, phone=keep'), { email: 'redact', phone: 'keep' });
    for (const bad of ['delete', 'mail=redact', 'email=maybe', 'email=redact=keep', '']) assert.equal(parsePersonalDataSetting(bad), undefined, bad);
  });

  it('resolves person > protection level > legal profile > ask, with sources', () => {
    const r = resolvePersonalDataPolicy({ user: { phone: 'keep' }, level: { phone: 'redact', email: 'redact' }, framework: { email: 'keep', identifiers: 'keep' } });
    assert.deepEqual(r.policy, { email: 'redact', phone: 'keep', identifiers: 'keep', mentions: 'ask', collector: 'ask', 'url-secrets': 'ask' });
    assert.deepEqual(r.sources, { email: 'protection-level', phone: 'user', identifiers: 'legal-framework', mentions: 'none', collector: 'none', 'url-secrets': 'none' });
    assert.deepEqual(openQuestions(r.policy), ['mentions', 'collector', 'url-secrets']);
    assert.throws(() => decidedPolicy(r.policy), /mentions/u);
  });

  it('asks everything when nothing is chosen, and high risk presets redact', () => {
    assert.deepEqual(openQuestions(resolvePersonalDataPolicy({}).policy), ['email', 'phone', 'identifiers', 'mentions', 'collector', 'url-secrets']);
    const high = resolvePersonalDataPolicy({ level: levelProfile('high-risk').defaults.personalData });
    assert.deepEqual(high.policy, all('redact'));
  });
});

describe('finding and blacking out personal data', () => {
  it('finds e-mail, phone, handles and listed names', () => {
    const text = 'Mail jane.doe@example.org or call +49 30 1234567, (030) 123-4567; follow @jdoe. Jane Doe said so.';
    const kinds = findPersonalData(text, { names: ['Jane Doe'] }).map((f) => [f.kind, text.slice(f.index, f.index + f.length)]);
    assert.deepEqual(kinds, [
      ['email', 'jane.doe@example.org'], ['phone', '+49 30 1234567'], ['phone', '(030) 123-4567'], ['identifiers', '@jdoe'], ['mentions', 'Jane Doe'],
    ]);
  });

  it('does not take dates, versions, addresses or plain numbers for phone numbers', () => {
    const text = 'On 2026-12-14 version 1.30.4 ran at 10.0.0.1, case 12345678, CVE-2026-1234, port 8080.';
    assert.deepEqual(findPersonalData(text), []);
  });

  it('matches names only as whole words', () => {
    assert.deepEqual(findPersonalData('Annabelle met Anna.', { names: ['Anna'] }).map((f) => f.index), [14]);
  });

  it('blacks out only what is set to redact and counts it', () => {
    const r = redactPersonalData('a@b.org, +44 20 7946 0000, @x, Max', { ...all('redact'), phone: 'keep' }, { names: ['Max'] });
    assert.equal(r.text, '[REDACTED-EMAIL], +44 20 7946 0000, [REDACTED-ID], [REDACTED-NAME]');
    assert.deepEqual(r.counts, { email: 1, phone: 0, identifiers: 1, mentions: 1, collector: 0, 'url-secrets': 0 });
    assert.equal(redactPersonalData('a@b.org', all('keep')).text, 'a@b.org');
  });

  it('blacks out the collector and secret values in addresses, keeping the address readable', () => {
    const text = 'Saved by Team-A/07 from https://example.org/a?id=5&token=abc123#x, see https://example.org/b.';
    const kinds = findPersonalData(text, { collector: ['Team-A/07'] }).map((f) => f.kind);
    assert.deepEqual(kinds, ['collector', 'url-secrets']);
    const r = redactPersonalData(text, all('redact'), { collector: ['Team-A/07'] });
    assert.equal(r.text, 'Saved by [REDACTED-COLLECTOR] from https://example.org/a?id=5&token=REDACTED#REDACTED, see https://example.org/b.');
    assert.deepEqual([r.counts.collector, r.counts['url-secrets']], [1, 1]);
    assert.equal(redactPersonalData(text, { ...all('redact'), collector: 'keep', 'url-secrets': 'keep' }, { collector: ['Team-A/07'] }).text, text);
  });

  it('applies the setting to structured address and collector fields', () => {
    assert.equal(exportUrl('https://example.org/?session=xyz', all('redact')), 'https://example.org/?session=REDACTED');
    assert.equal(exportUrl('https://example.org/?session=xyz', all('keep')), 'https://example.org/?session=xyz');
    assert.equal(exportCollector({ pseudonym: 'Team-A' }, all('redact')), undefined);
    assert.deepEqual(exportCollector({ pseudonym: 'Team-A' }, all('keep')), { pseudonym: 'Team-A' });
  });

  it('stays fast on hostile input', () => {
    const start = performance.now();
    findPersonalData(`${'+1 '.repeat(50_000)}${'a.'.repeat(50_000)}@${'@a'.repeat(50_000)}${'http://a'.repeat(20_000)}`, { names: ['aa'], collector: ['a a'] });
    assert.ok(performance.now() - start < 2000);
  });
});

describe('record of a choice', () => {
  it('needs a confirmed, decided setting and fits the schema', () => {
    const resolved = resolvePersonalDataPolicy({ user: { email: 'redact', phone: 'redact', identifiers: 'keep', collector: 'redact', 'url-secrets': 'redact' }, level: { mentions: 'redact' } });
    const fw = { id: 'gdpr', checkedAt: '2026-12-14', checkStatus: 'partly' as const, maintainer: 'print-to-pdf', stale: false };
    const choice = buildPersonalDataChoice({ at: '2026-12-14T10:00:00+01:00', caseId: '0b6c1f0e-2d3a-4c5b-9e8f-7a6b5c4d3e2f', protectionLevel: 'elevated', legalFramework: fw, resolved, confirmed: true });
    assert.deepEqual(checkSchema(JSON.parse(JSON.stringify(choice)), schema('personal-data-choice-v1')), []);
    assert.throws(() => buildPersonalDataChoice({ at: 'x', protectionLevel: 'standard', legalFramework: { id: 'none' }, resolved, confirmed: false }), /confirm/u);
    assert.throws(() => buildPersonalDataChoice({ at: 'x', protectionLevel: 'standard', legalFramework: { id: 'none' }, resolved: resolvePersonalDataPolicy({}), confirmed: true }), /open/u);
    const none = buildPersonalDataChoice({ at: 'x', protectionLevel: 'standard', legalFramework: { id: 'none' }, resolved, confirmed: true });
    assert.deepEqual(none.legalFramework, { id: 'none' });
    assert.throws(() => buildPersonalDataChoice({ at: 'x', protectionLevel: 'standard', legalFramework: { id: 'none', checkedAt: '2026-01-01' }, resolved, confirmed: true }));
  });
});
