/**
 * What: Tests for the Markdown noise rules.
 * Why: Cleaning must remove page furniture but never article content, in
 *   particular not flattened indicator tables, code or real images.
 * Security/quality: Uses fragments shaped like real pages (heise, The
 *   Register, netzpolitik.org, a CISA advisory).
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { cleanMarkdown } from '../src/mdclean.ts';

const para = 'Unbekannte haben das Buchungssystem der Jugendherbergen angegriffen. Der Landesverband bestätigte den Cyberangriff auf Anfrage.';

describe('cleanMarkdown', () => {
  it('removes advert markers, paging links and fragments', () => {
    const r = cleanMarkdown([para, 'Weiterlesen nach der Anzeige', '**Anzeige**', 'REG AD', '[Next →](https://x.example/?start=70)', '[', '* * *', '####', '[](https://x.example/)', para].join('\n\n'));
    assert.equal(r.markdown, `${para}\n\n${para}`);
    assert.equal(r.removed, 8);
  });

  it('removes the controls of an embedded player but keeps data lists', () => {
    const player = ['![Video abspielen](https://v.example/a.jpg)', 'Back', 'WiedergabegeschwindigkeitNormal', 'Qualität480p', '1080p', '720p', '0.25', '0.5', 'Normal', '1.25', '00:01', '/', '02:13'];
    const iocs = ['**IP Addresses**', '104.194.222\\[.\\]107', '146.0.77\\[.\\]141', '146.0.77\\[.\\]155', '**Hash**', 'a85299f78ab5dd05e7f0f11ecea165ea', 'LEMURLOOT', 'Web Shell', '**Email Address**', 'unlock@rsv-box\\[.\\]com'];
    const r = cleanMarkdown([para, ...player, para, ...iocs].join('\n\n'));
    assert.equal(r.markdown, [para, para, ...iocs].join('\n\n'));
  });

  it('removes boxes that start with a subscription heading, up to the next heading', () => {
    const r = cleanMarkdown([para, '### heise security abonnieren', 'Ob Sicherheitslücken oder Trojaner – alle Meldungen.', '### E-Mail-Adresse', '## Weiter im Artikel', para].join('\n\n'));
    assert.equal(r.markdown, ['## Weiter im Artikel', para].map(String).reduce((a, b) => `${a}\n\n${b}`, para));
  });

  it('removes leading navigation link lists only', () => {
    const nav = '-   [Alerts](https://x.example/a)\n-   [Hintergrund](https://x.example/h)';
    const sources = '-   [Quelle 1](https://x.example/q1)\n-   [Quelle 2](https://x.example/q2)';
    const r = cleanMarkdown([nav, para, '## Quellen', sources].join('\n\n'));
    assert.equal(r.markdown, [para, '## Quellen', sources].join('\n\n'));
  });

  it('removes advert and placeholder images but keeps described images', () => {
    const banner = '[![](https://shop.example/banner.png)](https://shop.example/?LPID=1)';
    const figure = '![Stress im Büro mit Telefon und Kalender](https://cdn.example/bild.png)';
    const r = cleanMarkdown([banner, para, '![](https://pixel.example/na/91e7)', figure].join('\n\n'));
    assert.equal(r.markdown, [para, figure].join('\n\n'));
  });

  it('never touches code, tables or quotes and turns mail links into text', () => {
    const code = '```\nrule X {\n  meta:\n\n  Author = "CISA"\n}\n```';
    const table = '| Datei | Hash |\n|---|---|\n| a | b |';
    const quote = '> Anzeige';
    const r = cleanMarkdown([code, table, quote, '([vbr](mailto:vbr@example.org "Volker"))'].join('\n\n'));
    assert.equal(r.markdown, [code, table, quote, '(vbr)'].join('\n\n'));
    assert.equal(r.removed, 0);
  });

  it('leaves clean text unchanged', () => {
    assert.deepEqual(cleanMarkdown(`${para}\n\n## Zwischentitel\n\n${para}`), { markdown: `${para}\n\n## Zwischentitel\n\n${para}`, removed: 0 });
  });
});
