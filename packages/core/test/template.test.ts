/**
 * What: Tests for HTML escaping, header and footer templates and print options.
 * Why: Title and URL come from the page and are placed into HTML; escaping is
 *   the main defence against a page tampering with its own evidence.
 * Security/quality: Uses hostile titles and URLs on purpose.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { buildPrintSettings, escapeHtml, footerTemplate, headerTemplate, tlpBadge } from '../src/index.ts';

const RLO = String.fromCodePoint(0x202e);
const evilTitle = `<script>alert("x")</script><span class="pageNumber"></span> & 'quoted' \`tick\``;

describe('escapeHtml', () => {
  it('escapes all special characters', () => {
    assert.equal(escapeHtml(`<a href="x">'&\`</a>`), '&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#96;&lt;/a&gt;');
  });
  it('does not decode existing entities', () => assert.equal(escapeHtml('&lt;'), '&amp;lt;'));
});

describe('headerTemplate', () => {
  const header = headerTemplate({ title: evilTitle, retrievedAt: '2026-12-11T22:15:03+01:00', locale: 'de' });
  it('contains no markup from the title', () => {
    assert.ok(!header.includes('<script'));
    assert.ok(!header.includes('class="pageNumber"'));
    assert.ok(header.includes('&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;'));
    assert.ok(header.includes('&#39;quoted&#39; &#96;tick&#96;'));
  });
  it('shows the German retrieval label and the timestamp', () => {
    assert.ok(header.includes('Abgerufen: 2026-12-11T22:15:03+01:00'));
  });
  it('sets an explicit font size (the browser default is zero)', () => assert.match(header, /font-size:\d+px/));
  it('uses the English label', () => {
    assert.ok(headerTemplate({ title: 'T', retrievedAt: 'x', locale: 'en' }).includes('Retrieved: x'));
  });
  it('shows "Ohne Titel" / "Untitled" for empty titles', () => {
    assert.ok(headerTemplate({ title: ' ', retrievedAt: 'x', locale: 'de' }).includes('>Ohne Titel<'));
    assert.ok(headerTemplate({ title: '', retrievedAt: 'x', locale: 'en' }).includes('>Untitled<'));
  });
  it('removes bidi overrides from the title', () => {
    assert.ok(!headerTemplate({ title: `abc${RLO}fdp`, retrievedAt: 'x', locale: 'de' }).includes(RLO));
  });
  it('shortens very long titles', () => {
    const h = headerTemplate({ title: 'x'.repeat(5000), retrievedAt: 'x', locale: 'de' });
    assert.ok(h.length < 1500);
  });
});

describe('footerTemplate', () => {
  it('shows the escaped URL and German page numbers', () => {
    const f = footerTemplate({ url: 'https://example.com/a?b=1&c="<x>"', locale: 'de' });
    assert.ok(f.includes('https://example.com/a?b=1&amp;c=&quot;&lt;x&gt;&quot;'));
    assert.ok(f.includes('Seite <span class="pageNumber"></span>/<span class="totalPages"></span>'));
  });
  it('uses "Page x of y" in English', () => {
    const f = footerTemplate({ url: 'https://example.com/', locale: 'en' });
    assert.ok(f.includes('Page <span class="pageNumber"></span> of <span class="totalPages"></span>'));
  });
});

describe('buildPrintSettings', () => {
  const settings = buildPrintSettings({
    url: 'https://user:secret@www.heise.de/news/x-11558144.html?a=1',
    title: 'Titel | heise online',
    retrievedAt: new Date('2026-12-11T21:15:03Z'),
    offsetMinutes: 60,
    locale: 'de',
  });
  it('prints with print media, no backgrounds, A4', () => {
    assert.equal(settings.media, 'print');
    assert.equal(settings.pdf.printBackground, false);
    assert.equal(settings.pdf.displayHeaderFooter, true);
    assert.equal(settings.pdf.preferCSSPageSize, false);
    assert.equal(settings.pdf.paperWidth, 8.2677);
    assert.equal(settings.pdf.paperHeight, 11.6929);
  });
  it('leaves margins large enough for header and footer', () => {
    assert.ok(settings.pdf.marginTop >= 0.7);
    assert.ok(settings.pdf.marginBottom >= 0.8);
  });
  it('puts title, timestamp and the full URL without login data into the templates', () => {
    assert.ok(settings.pdf.headerTemplate.includes('Titel | heise online'));
    assert.ok(settings.pdf.headerTemplate.includes('2026-12-11T22:15:03+01:00'));
    assert.ok(settings.pdf.footerTemplate.includes('https://www.heise.de/news/x-11558144.html?a=1'));
    assert.ok(!settings.pdf.footerTemplate.includes('secret'));
  });
  it('is frozen', () => {
    assert.ok(Object.isFrozen(settings));
    assert.ok(Object.isFrozen(settings.pdf));
  });
  it('rejects non-web URLs', () => {
    for (const url of ['file:///etc/passwd', 'javascript:alert(1)', 'chrome://settings', 'nonsense']) {
      assert.throws(() => buildPrintSettings({ url, title: 't', retrievedAt: new Date(), locale: 'de' }), TypeError);
    }
  });
});

describe('TLP label', () => {
  it('appears in header and footer in its TLP 2.0 colour on black', () => {
    const header = headerTemplate({ title: 'T', retrievedAt: 'x', locale: 'de', tlp: 'TLP:AMBER+STRICT' });
    const footer = footerTemplate({ url: 'https://example.com/', locale: 'de', tlp: 'TLP:RED' });
    assert.match(header, /background:#000;color:#FFC000;[^>]*>TLP:AMBER\+STRICT<\/span>/);
    assert.match(footer, /color:#FF2B2B;[^>]*>TLP:RED<\/span>/);
    assert.ok(header.includes('print-color-adjust:exact'));
  });
  it('defaults to TLP:CLEAR and refuses unknown labels', () => {
    assert.match(headerTemplate({ title: 'T', retrievedAt: 'x', locale: 'en' }), />TLP:CLEAR</);
    assert.throws(() => tlpBadge('<b>x</b>' as never), TypeError);
  });
});
