/**
 * What: Tests for reading page facts and building the Markdown file.
 * Why: Page data is untrusted; only clean, limited values may reach the
 *   record, and the front matter must not be breakable.
 * Security/quality: Uses raw data shaped like the in-page script's output,
 *   including hostile values, without a browser.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { articleMarkdown, buildExtractorScript, cleanLongText, extractPage, normaliseDate, pageFacts } from '../src/extract.ts';

const PAGE = 'https://news.example.org/2026/story';

describe('normaliseDate', () => {
  it('keeps ISO dates as stated and fixes small format differences', () => {
    assert.equal(normaliseDate('2026-12-11T15:11:47+01:00'), '2026-12-11T15:11:47+01:00');
    assert.equal(normaliseDate('2026-12-11 15:11:47+0100'), '2026-12-11T15:11:47+01:00');
    assert.equal(normaliseDate('2026-12-11T15:11:47.123z'), '2026-12-11T15:11:47.123Z');
    assert.equal(normaliseDate('2026-12-11'), '2026-12-11');
    assert.equal(normaliseDate(' 2026-12-11T15:11 '), '2026-12-11T15:11');
  });

  it('refuses anything else', () => {
    for (const bad of ['11.12.2026', 'yesterday', '2026-13-45', '2024-02-31', '2024-01-01T99:99', '2024-01-01T10:00+25:00', '', 42, null, '2026-12-11T15:11:47+01:00<script>']) {
      assert.equal(normaliseDate(bad), undefined);
    }
  });
});

describe('pageFacts', () => {
  it('prefers JSON-LD, then meta tags, and records the origin', () => {
    const facts = pageFacts({
      lang: 'de',
      canonical: '/2026/story?ref=x',
      metas: [['article:published_time', '2026-12-10T08:00:00+01:00'], ['article:modified_time', '2026-12-11T09:00:00+01:00'], ['og:site_name', 'Example News'], ['description', 'Kurz  und\nknapp']],
      jsonld: [
        '{not json',
        JSON.stringify({ '@context': 'https://schema.org', '@graph': [{ '@type': 'WebSite', name: 'x' }, { '@type': 'NewsArticle', datePublished: '2026-12-09T07:00:00Z', author: [{ '@type': 'Person', name: 'A. Autorin' }, 'B. Autor'], publisher: { name: 'Example Verlag' }, articleSection: ['IT-Sicherheit'], keywords: 'Ransomware, CVE' }] }),
      ],
      times: ['2026-01-01'],
      links: [['https://a.example/x', ' Link\u202e text '], ['javascript:alert(1)', 'bad'], ['https://user:pw@b.example/', 'creds'], ['https://a.example/x', 'dup'], ['data:text/html,x', '']],
    }, PAGE);
    assert.deepEqual(facts.published, { value: '2026-12-09T07:00:00Z', origin: 'json-ld' });
    assert.deepEqual(facts.modified, { value: '2026-12-11T09:00:00+01:00', origin: 'meta:article:modified_time' });
    assert.deepEqual(facts.authors, ['A. Autorin', 'B. Autor']);
    assert.equal(facts.publisher, 'Example Verlag');
    assert.equal(facts.section, 'IT-Sicherheit');
    assert.deepEqual(facts.keywords, ['Ransomware', 'CVE']);
    assert.equal(facts.canonicalUrl, 'https://news.example.org/2026/story?ref=x');
    assert.equal(facts.description, 'Kurz und knapp');
    assert.equal(facts.language, 'de');
    assert.deepEqual(facts.links, [{ href: 'https://a.example/x', text: 'Link text' }, { href: 'https://b.example/', text: 'creds' }]);
  });

  it('falls back to the first <time> element and skips bad values', () => {
    const facts = pageFacts({ lang: 'not a language!', canonical: 'javascript:x', metas: [['author', 'https://example.org/me']], jsonld: [], times: ['2026-12-01T10:00:00+01:00'] }, PAGE);
    assert.deepEqual(facts.published, { value: '2026-12-01T10:00:00+01:00', origin: 'time-element' });
    assert.equal(facts.language, undefined);
    assert.equal(facts.canonicalUrl, undefined);
    assert.equal(facts.authors, undefined);
  });

  it('finds dates in a later JSON-LD object, in more meta names and in marked-up <time> elements', () => {
    const later = pageFacts({ metas: [], jsonld: [JSON.stringify([{ '@type': 'NewsArticle', headline: 'x' }, { '@type': 'WebPage', dateCreated: '2026-12-12T09:01:59Z' }])], times: [] }, PAGE);
    assert.deepEqual(later.published, { value: '2026-12-12T09:01:59Z', origin: 'json-ld:dateCreated' });
    const meta = pageFacts({ metas: [['dc.date', '2026-12-10']], jsonld: [], times: [] }, PAGE);
    assert.deepEqual(meta.published, { value: '2026-12-10', origin: 'meta:dc.date' });
    const marked = pageFacts({ metas: [], jsonld: [], times: [], timePublished: '2026-12-12T11:29:54-03:00', timeModified: '2026-12-12T11:30:00-03:00' }, PAGE);
    assert.deepEqual(marked.published, { value: '2026-12-12T11:29:54-03:00', origin: 'time-element:datePublished' });
    assert.deepEqual(marked.modified, { value: '2026-12-12T11:30:00-03:00', origin: 'time-element:dateModified' });
  });

  it('copes with wrong types everywhere', () => {
    assert.deepEqual(pageFacts({ lang: 5, canonical: {}, metas: 'x', jsonld: {}, times: null, links: [1, [null]] }, PAGE), {});
  });
});

describe('articleMarkdown', () => {
  it('writes safe front matter, the title and the text', () => {
    const md = articleMarkdown(
      { title: 'Titel "mit"\n---\nevil: yes', url: PAGE, finalUrl: PAGE, retrievedAt: '2026-12-12T10:30:15+01:00', tlp: 'TLP:AMBER', facts: { authors: ['A "B"'] } },
      'Text **fett**',
    );
    const front = md.split('\n---\n')[0] ?? '';
    assert.ok(md.startsWith('---\ntitle: "Titel \\"mit\\"\\n---\\nevil: yes"\n'));
    assert.ok(!/^evil:/mu.test(front));
    assert.match(md, /^authors: \["A \\"B\\""\]$/mu);
    assert.match(md, /^contentTrust: "untrusted-external"$/mu);
    assert.match(md, /^tlp: "TLP:AMBER"$/mu);
    assert.match(md, /^# Titel "mit" --- evil: yes$/mu);
    const html = articleMarkdown({ title: '<img src=x onerror=alert(1)>\u202e', url: PAGE, finalUrl: PAGE, retrievedAt: 'x', tlp: 'TLP:CLEAR', facts: {} }, '');
    assert.match(html, /^# \\<img src=x onerror=alert\(1\)>$/mu);
    assert.ok(md.endsWith('Text **fett**\n'));
  });

  it('removes control and direction characters from long text but keeps lines', () => {
    assert.equal(cleanLongText('a\r\nb\u0000c\u202ed\te', 100), 'a\nbcd\te');
    assert.equal(cleanLongText('abcdef', 3), 'abc');
  });
});

describe('buildExtractorScript and extractPage', () => {
  it('wraps both libraries without globals', () => {
    const script = buildExtractorScript('module.exports = function R(){};', 'module.exports = function T(){};');
    assert.match(script, /^\(function pageScript\(/u);
    assert.match(script, /var module=\{exports:\{\}\}/u);
    assert.ok(script.endsWith(', document)'));
  });

  it('runs in an isolated world and never throws', async () => {
    const calls: string[] = [];
    const send = async (method: string, params?: Record<string, unknown>) => {
      calls.push(method);
      if (method === 'Page.getFrameTree') return { frameTree: { frame: { id: 'F1' } } };
      if (method === 'Page.createIsolatedWorld') {
        assert.equal(params?.['frameId'], 'F1');
        return { executionContextId: 7 };
      }
      assert.equal(params?.['contextId'], 7);
      assert.equal(params?.['returnByValue'], true);
      return { result: { value: { lang: 'en', markdown: '  Hello\u0007 world  ', text: 'CVE-2026-1234', errors: [] } } };
    };
    const r = await extractPage(send, 'x', PAGE);
    assert.deepEqual(calls, ['Page.getFrameTree', 'Page.createIsolatedWorld', 'Runtime.evaluate']);
    assert.equal(r.markdown, 'Hello world');
    assert.equal(r.facts.language, 'en');
    const failed = await extractPage(async () => ({ exceptionDetails: { text: 'boom' } }), 'x', PAGE);
    assert.match(failed.note ?? '', /could not be read/u);
    assert.equal(failed.markdown, undefined);
  });
});
