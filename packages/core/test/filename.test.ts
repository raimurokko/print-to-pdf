/**
 * What: Tests for file-name derivation, sanitising and collision handling.
 * Why: The file name is the first thing a person sees of saved evidence; it
 *   must be faithful to the headline and always safe to write.
 * Security/quality: Covers hostile input (path separators, reserved names,
 *   bidi characters, overlong text) as well as normal news URLs.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  baseNameFromUrl, filenameFromUrl, MAX_BASE_BYTES, sanitizeBaseName, sanitizeSubfolder, sidecarFilename, stripSiteSuffix, truncateUtf8, uniqueFilename,
} from '../src/index.ts';

const bytes = (s: string) => new TextEncoder().encode(s).length;

describe('filenameFromUrl – URL slug', () => {
  const cases: Array<[string, string]> = [
    ['https://www.heise.de/news/Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing-11558144.html',
      'Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing.pdf'],
    ['https://www.heise.de/news/Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing-11558144.html?wt_mc=rss.red.ho.ho.atom.beitrag.beitrag#nav_top',
      'Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing.pdf'],
    ['https://example.com/security/ransomware-attack-on-city-hall/', 'ransomware-attack-on-city-hall.pdf'],
    ['https://example.com/security/ransomware-attack-on-city-hall', 'ransomware-attack-on-city-hall.pdf'],
    ['https://example.com/blog/my-story/index.html', 'my-story.pdf'],
    ['https://www.zeit.de/digital/2026-12/datenleck-krankenkasse/komplettansicht', 'datenleck-krankenkasse.pdf'],
    ['https://example.com/news/Hackerangriff-auf-Stadtwerke-München-123456.php', 'Hackerangriff-auf-Stadtwerke-München.pdf'],
    ['https://example.com/news/Hackerangriff-auf-Stadtwerke-M%C3%BCnchen-123456.htm', 'Hackerangriff-auf-Stadtwerke-München.pdf'],
    ['https://www.golem.de/news/datenleck-bei-versandhaendler-2612-201234.html', 'datenleck-bei-versandhaendler.pdf'],
    ['https://www.spiegel.de/netzwelt/web/cyberangriff-auf-klinik-a-1b2c3d4e-0000-4111-8222-123456789abc', 'cyberangriff-auf-klinik.pdf'],
    ['https://example.com/top-10-sicherheitsluecken-2026', 'top-10-sicherheitsluecken-2026.pdf'],
    ['https://example.com/windows-11-patch-schliesst-zero-day', 'windows-11-patch-schliesst-zero-day.pdf'],
    ['HTTPS://EXAMPLE.COM/Some_Report.ASPX', 'Some_Report.pdf'],
  ];
  for (const [url, expected] of cases) {
    it(`${url} → ${expected}`, () => assert.equal(filenameFromUrl(url), expected));
  }

  it('keeps the full name without shortening', () => {
    const slug = 'a'.repeat(20) + '-sehr-langer-titel-der-nicht-gekuerzt-werden-darf-weil-er-vollstaendig-sein-soll';
    assert.equal(filenameFromUrl(`https://example.com/${slug}-99999999.html`), `${slug}.pdf`);
  });

  it('decodes an encoded slash and spaces safely', () => {
    assert.equal(filenameFromUrl('https://example.com/a%2Fb%20c'), 'a-b-c.pdf');
  });

  it('does not break on malformed percent-encoding', () => {
    assert.equal(filenameFromUrl('https://example.com/bericht-%E0%A4%A'), 'bericht-%E0%A4%A.pdf');
  });
});

describe('filenameFromUrl – fallbacks', () => {
  it('uses the title for /article/123 and strips " | heise online"', () => {
    assert.equal(
      filenameFromUrl('https://www.heise.de/article/123', 'Jugendherbergen warnen vor WhatsApp-Phishing | heise online'),
      'Jugendherbergen-warnen-vor-WhatsApp-Phishing.pdf',
    );
  });

  it('strips " - DER SPIEGEL" because it names the host', () => {
    assert.equal(
      filenameFromUrl('https://www.spiegel.de/', 'Cyberangriff legt Klinik lahm - DER SPIEGEL'),
      'Cyberangriff-legt-Klinik-lahm.pdf',
    );
  });

  it('uses the title for an empty path', () => {
    assert.equal(filenameFromUrl('https://example.com', 'Datenleck bei Händler'), 'Datenleck-bei-Händler.pdf');
  });

  it('uses the title for a generic last segment like /news/', () => {
    assert.equal(filenameFromUrl('https://example.com/news/', 'Neue Phishing-Welle'), 'Neue-Phishing-Welle.pdf');
  });

  it('falls back to the host name without www', () => {
    assert.equal(filenameFromUrl('https://www.example.org/'), 'example-org.pdf');
    assert.equal(filenameFromUrl('https://www.example.org/article/123', '   '), 'example-org.pdf');
    assert.equal(filenameFromUrl('https://example.org/2026/12/11/'), 'example-org.pdf');
  });

  it('falls back to "webpage" for invalid or non-web URLs without title', () => {
    assert.equal(filenameFromUrl('not a url'), 'webpage.pdf');
    assert.equal(filenameFromUrl('file:///etc/passwd'), 'webpage.pdf');
    assert.equal(filenameFromUrl('javascript:alert(1)'), 'webpage.pdf');
  });

  it('uses the title for non-web URLs if one is given', () => {
    assert.equal(filenameFromUrl('file:///tmp/x.html', 'Lokaler Bericht'), 'Lokaler-Bericht.pdf');
  });
});

describe('stripSiteSuffix', () => {
  it('keeps headline parts after " - " that do not name the site', () => {
    assert.equal(stripSiteSuffix('Angriff auf X - was wir wissen', 'www.example.com'), 'Angriff auf X - was wir wissen');
  });
  it('removes up to two site parts', () => {
    assert.equal(stripSiteSuffix('Titel | Security | heise online', 'www.heise.de'), 'Titel');
    assert.equal(stripSiteSuffix('Titel - Netzwelt - DER SPIEGEL', 'www.spiegel.de'), 'Titel - Netzwelt');
  });
  it('never empties the title', () => {
    assert.equal(stripSiteSuffix('| heise online', 'www.heise.de'), '| heise online');
  });
});

describe('sanitizeBaseName', () => {
  it('replaces characters forbidden on macOS or Windows', () => {
    assert.equal(sanitizeBaseName('a<b>c:d"e/f\\g|h?i*j'), 'a-b-c-d-e-f-g-h-i-j');
  });
  it('removes control, zero-width and bidi characters', () => {
    assert.equal(sanitizeBaseName('evil\u202Efdp.exe'), 'evil-fdp-exe');
    assert.equal(sanitizeBaseName('a\u0000b\u200Bc\nd'), 'a-b-c-d');
  });
  it('removes leading dots and trailing dots or spaces', () => {
    assert.equal(sanitizeBaseName('...hidden. '), 'hidden');
  });
  it('defuses reserved Windows device names', () => {
    assert.equal(sanitizeBaseName('CON'), '_CON');
    assert.equal(sanitizeBaseName('lpt1.txt'), 'lpt1-txt');
    assert.equal(sanitizeBaseName('Version 1.2.3'), 'Version-1-2-3');
    assert.equal(sanitizeBaseName('console'), 'console');
  });
  it('normalises umlauts to NFC', () => {
    const decomposed = 'Mu\u0308nchen';
    assert.equal(sanitizeBaseName(decomposed), 'München');
  });
  it('caps the length in UTF-8 bytes without splitting characters', () => {
    const long = 'Ä'.repeat(300);
    const out = sanitizeBaseName(long);
    assert.ok(bytes(out) <= MAX_BASE_BYTES);
    assert.equal(out, 'Ä'.repeat(Math.floor((MAX_BASE_BYTES - 1) / 2)));
  });
  it('keeps emoji sequences whole when cutting', () => {
    const family = '👨\u200D👩\u200D👧';
    const out = truncateUtf8(family.repeat(20), 30);
    assert.equal(out, family.repeat(Math.floor(30 / bytes(family))));
  });
  it('caps overlong slugs from a URL', () => {
    const name = baseNameFromUrl(`https://example.com/${'wort-'.repeat(100)}ende`);
    assert.ok(bytes(name) <= MAX_BASE_BYTES);
    assert.ok(!name.endsWith('-'));
  });
});

describe('uniqueFilename and sidecarFilename', () => {
  it('returns the name if it is free', () => {
    assert.equal(uniqueFilename('a.pdf', new Set()), 'a.pdf');
  });
  it('adds " (1)", " (2)" for duplicates, as Chrome does', () => {
    assert.equal(uniqueFilename('a.pdf', new Set(['a.pdf'])), 'a (1).pdf');
    assert.equal(uniqueFilename('a.pdf', new Set(['a.pdf', 'a (1).pdf'])), 'a (2).pdf');
  });
  it('compares case-insensitively and in NFC', () => {
    assert.equal(uniqueFilename('Bericht.pdf', new Set(['bericht.PDF'])), 'Bericht (1).pdf');
    assert.equal(uniqueFilename('München.pdf', new Set(['Mu\u0308nchen.pdf'])), 'München (1).pdf');
  });
  it('accepts a check function, e.g. one that also checks the sidecar', () => {
    const existing = new Set(['a.pdf', 'a (1).json']);
    const taken = (n: string) => existing.has(n) || existing.has(sidecarFilename(n));
    assert.equal(uniqueFilename('a.pdf', taken), 'a (2).pdf');
  });
  it('handles names without extension', () => {
    assert.equal(uniqueFilename('readme', new Set(['readme'])), 'readme (1)');
  });
  it('gives up instead of looping forever', () => {
    assert.throws(() => uniqueFilename('a.pdf', () => true), /No free file name/);
  });
  it('derives the sidecar name', () => {
    assert.equal(sidecarFilename('a (1).pdf'), 'a (1).json');
    assert.equal(sidecarFilename('a.PDF'), 'a.json');
    assert.equal(sidecarFilename('a'), 'a.json');
  });
});

describe('sanitizeSubfolder', () => {
  it('keeps a normal relative path', () => {
    assert.equal(sanitizeSubfolder('Belege/Cyber'), 'Belege/Cyber');
    assert.equal(sanitizeSubfolder(' Belege \\ Cyber 2026 '), 'Belege/Cyber-2026');
    assert.equal(sanitizeSubfolder(''), '');
  });
  it('can never leave the Downloads folder', () => {
    assert.equal(sanitizeSubfolder('../../etc'), 'etc');
    assert.equal(sanitizeSubfolder('/abs/./path/'), 'abs/path');
    assert.equal(sanitizeSubfolder('..'), '');
    assert.equal(sanitizeSubfolder('a/b/c/d/e/f/g'), 'a/b/c/d/e');
    assert.equal(sanitizeSubfolder('C:/x'), 'C/x');
    assert.equal(sanitizeSubfolder('...hidden'), 'hidden');
  });
});
