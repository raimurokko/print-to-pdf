/**
 * What: Tests reading dates from visible text.
 * Why: Authority pages often give their date only as words; a wrong date
 *   in evidence is worse than none.
 * Security/quality: Texts modelled on real page starts in several languages.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { articleMarkdown, pageFacts } from '../src/extract.ts';
import { datesFromText } from '../src/textdate.ts';

const NOW = new Date('2026-12-13T12:00:00Z');

describe('datesFromText', () => {
  it('reads labelled dates in several languages and forms', () => {
    const cases: Array<[string, string]> = [
      ['Erste Veröffentlichung Datum 10.08.2022 Quelle', '2022-08-10'],
      ['Published on 11 December 2026 Armed Forces', '2026-12-11'],
      ['By Xinhu Published: Dec 13, 2026 08:07 AM', '2026-12-13'],
      ['Опубликовано 12 декабря 2026', '2026-12-12'],
      ['发布时间：2026年12月12日', '2026-12-12'],
      ['Publicado el 5 de diciembre de 2026', '2026-12-05'],
      ['veröffentlicht am 28. November 2026', '2026-11-28'],
    ];
    for (const [text, value] of cases) assert.deepEqual(datesFromText(text, NOW).published, { value, labelled: true }, text);
  });

  it('separates first version and last change', () => {
    const fr = datesFromText('Titre Mitel Date de la première version 19 novembre 2026 Date de la dernière version 11 décembre 2026 Source(s) Bulletin du 18 novembre 2026', NOW);
    assert.deepEqual(fr, { published: { value: '2026-11-19', labelled: true }, modified: { value: '2026-12-11' } });
    const jp = datesFromText('JPCERT-AT-2026-0036 JPCERT/CC 2026-12-01(Initial) 2026-12-10(Update) I. Overview', NOW);
    assert.deepEqual(jp, { published: { value: '2026-12-01', labelled: true }, modified: { value: '2026-12-10' } });
  });

  it('takes an unlabelled date only near the start, and says so', () => {
    assert.deepEqual(datesFromText('December 11, 2026 6 Comments Cryptomus', NOW).published, { value: '2026-12-11', labelled: false });
    assert.equal(datesFromText(`${'word '.repeat(200)} 11.12.2026`, NOW).published, undefined);
  });

  it('refuses impossible, future, old and version-like values', () => {
    assert.deepEqual(datesFromText('31.02.2026 and 2030-01-01 and 01.01.1985', NOW), {});
    assert.deepEqual(datesFromText('Nothing here but version 1.2.2026', NOW), {});
  });
});

describe('pageFacts with text dates', () => {
  it('uses the text only without a machine-readable date, marked low confidence', () => {
    const page = 'https://www.example.org/a';
    const fromText = pageFacts({ metas: [], jsonld: [], times: [], dateText: 'Datum 10.08.2022 Text' }, page);
    assert.deepEqual(fromText.published, { value: '2022-08-10', origin: 'text-pattern', confidence: 'low' });
    const stated = pageFacts({ metas: [['article:published_time', '2026-12-01T10:00:00Z']], jsonld: [], times: [], dateText: 'Datum 10.08.2022 Text' }, page);
    assert.deepEqual(stated.published, { value: '2026-12-01T10:00:00Z', origin: 'meta:article:published_time' });
  });

  it('flags a text date in the Markdown front matter', () => {
    const md = articleMarkdown({ title: 'T', url: 'https://www.example.org/a', finalUrl: 'https://www.example.org/a', retrievedAt: '2026-12-13T10:00:00+01:00', tlp: 'TLP:CLEAR', facts: { published: { value: '2022-08-10', origin: 'text-pattern', confidence: 'low' } } }, 'Text');
    assert.match(md, /published: "2022-08-10"\npublishedConfidence: "low \(read from page text\)"/u);
  });
});
