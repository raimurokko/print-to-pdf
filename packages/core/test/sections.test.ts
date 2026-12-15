/**
 * What: Tests for the section identifiers of the article text.
 * Why: Identifiers are cited by later summaries; they must stay stable for
 *   unchanged passages, differ for changed ones and never pile up.
 * Security/quality: Pure functions; no network.
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, it } from 'node:test';
import { addSectionIds, MAX_LISTED_SECTIONS, normaliseSectionText, SECTION_ID, stripSectionIds } from '../src/index.ts';

const TEXT = ['## Lage', '', 'Erster Absatz\nmit Umbruch.', '', '- eins\n- zwei', '', '> Zitat', '', '```\ncode\n\nmit Leerzeile\n```', '', 'Erster Absatz mit Umbruch.'].join('\n');

describe('section identifiers', () => {
  it('removes only whole marker lines for reading', async () => {
    const md = '# Title\n\nSame.\n\nSame.\n\nText <!-- s-1a2b3c4d --> inline\n\n<!-- s-zzzzzzzz -->';
    const marked = (await addSectionIds(md)).markdown;
    assert.ok(marked.includes('-2 -->'), 'repeated block marker present');
    assert.equal(stripSectionIds(marked).replace(/\n{3,}/gu, '\n\n').trim(), md);
    assert.equal(stripSectionIds('<!-- s-1a2b3c4d -->\r\nText'), 'Text');
  });

  it('puts an identifier before every block and lists kind, level and checksum', async () => {
    const { markdown, sections } = await addSectionIds(TEXT);
    assert.deepEqual(sections.map((s) => s.kind), ['heading', 'paragraph', 'list', 'quote', 'code', 'paragraph']);
    assert.equal(sections[0]!.level, 2);
    for (const s of sections) assert.match(s.id, SECTION_ID);
    const expected = createHash('sha256').update(normaliseSectionText('Erster Absatz\nmit Umbruch.')).digest('hex');
    assert.equal(sections[1]!.sha256, expected);
    assert.equal(sections[1]!.id, `s-${expected.slice(0, 8)}`);
    // The same passage again (only line breaks differ) gets "-2".
    assert.equal(sections[5]!.id, `${sections[1]!.id}-2`);
    assert.match(markdown, new RegExp(`^<!-- ${sections[0]!.id} -->\\n\\n## Lage`, 'u'));
    // The fenced code block stays whole, blank line included.
    assert.match(markdown, /```\ncode\n\nmit Leerzeile\n```/u);
  });

  it('keeps identifiers when other paragraphs are added', async () => {
    const first = await addSectionIds(TEXT);
    const changed = await addSectionIds(`Neuer Anfang.\n\n${TEXT}`);
    assert.deepEqual(changed.sections.slice(1).map((s) => s.id), first.sections.map((s) => s.id));
  });

  it('keeps a longer code fence whole, with shorter fences and comment lines inside it', async () => {
    const code = ['````', 'line1', '```', '', '<!-- s-deadbeef -->', '', 'payload', '```', '````'].join('\n');
    const { markdown, sections } = await addSectionIds(`Vorher.\n\n${code}\n\nNachher.`);
    assert.deepEqual(sections.map((s) => s.kind), ['paragraph', 'code', 'paragraph']);
    // The page's own comment inside the code stays, and no identifier is put into the code.
    assert.ok(markdown.includes(code));
    assert.equal((markdown.match(/<!-- s-/gu) ?? []).length, 4);
  });

  it('never removes page text that looks like an identifier', async () => {
    const { markdown, sections } = await addSectionIds('<!-- s-deadbeef -->\n\nText');
    assert.equal(sections.length, 2);
    assert.ok(markdown.includes('<!-- s-deadbeef -->'));
  });

  it('gives changed wording a new identifier, and the same text in another Unicode form the same one', async () => {
    const a = await addSectionIds('Café');
    const b = await addSectionIds('Café');
    const c = await addSectionIds('Cafe');
    assert.equal(a.sections[0]!.id, b.sections[0]!.id);
    assert.notEqual(a.sections[0]!.id, c.sections[0]!.id);
  });

  it('marks and lists at most the fixed number of blocks', async () => {
    const many = Array.from({ length: MAX_LISTED_SECTIONS + 5 }, (_, i) => `Absatz ${i}`).join('\n\n');
    const { sections, markdown } = await addSectionIds(many);
    assert.equal(sections.length, MAX_LISTED_SECTIONS);
    // Blocks after the limit follow without an identifier: time and size stay bounded.
    assert.equal((markdown.match(/<!-- s-/gu) ?? []).length, MAX_LISTED_SECTIONS);
    assert.ok(markdown.endsWith(`Absatz ${MAX_LISTED_SECTIONS + 4}`));
  });
});
