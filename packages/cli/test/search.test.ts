/**
 * What: Tests for full-text search, case selectors and the data of the case
 *   report, on a case with 50 captures made by the real writer, also
 *   through the command line.
 * Why: A case of 50 captures must be searchable with marked hits, keep its
 *   selector list, refuse encrypted folders and never index a changed file.
 * Security/quality: Checks that searching writes no file anywhere (the
 *   index lives in memory), that page text cannot fake a hit marker or
 *   inject query syntax, that selectors.json is private (0600 where the
 *   system supports it), and that the JSON output fits the published
 *   schema, that the report names the role of each case step, and that the
 *   report's browser gets the proxy of the run (never the direct path). The
 *   browser is only started by the end-to-end test (PTP_E2E=1).
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { addSectionIds, articleFileFor, buildPdfDocumentInfo, caseReportHtml, evidenceForCapture, findIdentifiers, type Capture } from '@print-to-pdf/core';
import { addToCase, initCase } from '../src/case.ts';
import { caseReportInput, writeCaseReport } from '../src/casereport.ts';
import { changeSelectors } from '../src/caseselectors.ts';
import { run } from '../src/run.ts';
import { CollectionIndex, loadCollection, SearchError } from '../src/search.ts';
import { saveBundle } from '../src/writer.ts';
import { checkSchema } from '../../core/test/schema-check.ts';

let root = '';
let dir = '';

/** Lists every file below a folder (to show nothing new was written). */
async function allFiles(folder: string): Promise<string[]> {
  const out: string[] = [];
  for (const e of await readdir(folder, { withFileTypes: true, recursive: true })) if (e.isFile()) out.push(join(e.parentPath, e.name));
  return out.sort();
}

/** Text of capture n: a few carry the words the tests look for. */
function body(n: number): string {
  if (n === 7) return 'Angriff auf den Hafen Nord. Die Gruppe nutzte CVE-2024-3094 und den Server evil[.]example.';
  if (n === 12) return 'Müller berichtet über Straßensperren in München.';
  if (n === 20) return `Seite mit falschen Markern \uE000Hafen\uE001 und Abfrage "a" OR b NEAR(c).`;
  return `Bericht Nummer ${n} über das Wetter an der Küste.`;
}

/** Saves capture n with the real writer and takes it into the case. */
async function capture(loose: string, n: number): Promise<void> {
  const date = new Date(Date.UTC(2026, 11, 13, 9, Math.floor(n / 60), n % 60));
  const text = body(n);
  const c: Capture = {
    pdf: Uint8Array.of(1, 2, n), sha256: '', suggestedName: `p${n}.pdf`, baseName: `p${n}`, url: `https://example.com/${n}`, finalUrl: `https://example.com/${n}`,
    title: n === 12 ? 'Müller: Bericht aus München' : `Seite ${n}`, retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: n === 30 ? 'TLP:AMBER' : 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, n), notes: [],
    docInfo: buildPdfDocumentInfo({ url: `https://example.com/${n}`, title: `Seite ${n}`, retrievedAt: date, offsetMinutes: 60 }),
    // As in a real capture, every block of the article carries a section marker.
    articleBody: (await addSectionIds(text)).markdown, page: { identifiers: findIdentifiers(text) },
  };
  const article = articleFileFor(c);
  const saved = await saveBundle(loose, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: c.tlp, ...(article === undefined ? {} : { article }), makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } });
  await addToCase(dir, saved.folder);
}

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-search-'));
  dir = join(root, 'case');
  await initCase(dir, { title: 'Hafen Nord' });
  await mkdir(join(root, 'loose'), { recursive: true });
  for (let n = 1; n <= 50; n += 1) await capture(join(root, 'loose'), n);
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

describe('search', () => {
  it('finds captures of a 50-capture case by word, accents ignored, with marked hits', async () => {
    const collection = await loadCollection([dir]);
    assert.equal(collection.kind, 'case');
    assert.equal(collection.captures.length, 50);
    assert.deepEqual(collection.skipped, []);
    const index = await CollectionIndex.build(collection.captures);
    try {
      const hits = index.search('munchen');
      assert.equal(hits.length, 1);
      assert.equal(hits[0]?.capture.title, 'Müller: Bericht aus München');
      assert.ok(hits[0]?.title.includes('\uE000München\uE001'));
      assert.equal(index.search('"Hafen Nord"').length, 1);
      assert.equal(index.search('cve-2024-3094')[0]?.capture.url, 'https://example.com/7');
      assert.equal(index.search('evil.example').length, 1, 'defanged text found with plain input');
      assert.equal(index.search('straßensperr*').length, 1, 'prefix');
      assert.equal(index.search('wetter').length, 47);
      assert.equal(index.search('wetter', 5).length, 5);
    } finally {
      index.close();
    }
  });

  it('treats query operators as text and strips fake markers from pages', async () => {
    const index = await CollectionIndex.build((await loadCollection([dir])).captures);
    try {
      const hits = index.search('OR NEAR');
      assert.equal(hits.length, 1);
      assert.equal(hits[0]?.capture.url, 'https://example.com/20');
      // The page's own marker characters are gone; only real hits are marked.
      assert.ok(!hits[0]?.snippet.includes('\uE000Hafen'), hits[0]?.snippet);
      assert.ok(hits[0]?.snippet.includes('\uE000OR\uE001'));
    } finally {
      index.close();
    }
  });

  it('never matches or shows section markers', async () => {
    const id = (await addSectionIds(body(7))).sections[0]?.id ?? '';
    const hex = id.slice(2);
    assert.match(hex, /^[0-9a-f]{8}$/u);
    const index = await CollectionIndex.build((await loadCollection([dir])).captures);
    try {
      assert.equal(index.search('s').length, 0, 'the "s" of every marker is not indexed');
      assert.equal(index.search(hex).length, 0, 'a capture is not found by its own marker');
      const prefix = { value: `${hex.slice(0, 4)}*`, kind: 'term' as const, addedAt: '2026-12-15T10:00:00+01:00' };
      assert.equal(index.selectorHits([prefix]).get(prefix)?.size, 0, 'a prefix selector does not hit a marker');
      const hits = index.search('hafen');
      assert.ok(hits.length > 0);
      for (const h of hits) assert.ok(!h.snippet.includes('<!--') && !h.snippet.includes(id), h.snippet);
    } finally {
      index.close();
    }
  });

  it('leaves out a capture whose article no longer matches its manifest', async () => {
    const names = (await readdir(dir)).filter((n) => n.endsWith('__ptp'));
    const victim = join(dir, names[1] as string);
    const md = (await readdir(victim)).find((n) => n.endsWith('.md') && n !== 'capture-report.md') as string;
    const before = await readFile(join(victim, md));
    await writeFile(join(victim, md), `${before.toString('utf8')}\nuntergeschoben`);
    try {
      const collection = await loadCollection([dir]);
      assert.deepEqual(collection.skipped, [{ id: names[1], reason: 'changed' }]);
      const index = await CollectionIndex.build(collection.captures);
      assert.equal(index.search('untergeschoben').length, 0);
      index.close();
    } finally {
      await writeFile(join(victim, md), before);
    }
  });

  it('refuses an encrypted case folder', async () => {
    const locked = join(root, 'locked');
    await mkdir(locked);
    await writeFile(join(locked, 'case.json'), JSON.stringify({ schema: 'print-to-pdf/case', caseId: 'x', encrypted: {} }));
    await writeFile(join(locked, 'seal.jsonl'), '');
    await assert.rejects(loadCollection([locked]), (e: unknown) => e instanceof SearchError && e.reason === 'encrypted');
    await assert.rejects(changeSelectors(locked, 'add', ['x1']), (e: unknown) => e instanceof SearchError && e.reason === 'encrypted');
  });

  it('works through the command line, writes no file and fits the event schema', async () => {
    const filesBefore = await allFiles(root);
    const out: string[] = [];
    const io = { out: (t: string) => out.push(t), err: () => undefined };
    assert.equal(await run(['search', 'hafen', '--case', dir, '--lang', 'en', '--json'], {}, io), 0);
    const event = JSON.parse(out[0] as string) as { event: string; hits: Array<{ title: string; snippet: string }>; searched: number };
    assert.equal(event.event, 'search');
    assert.equal(event.searched, 50);
    assert.ok(event.hits.some((h) => h.snippet.includes('[[Hafen]]')));
    const eventSchema = JSON.parse(await readFile(new URL('../../../schema/event-v1.schema.json', import.meta.url), 'utf8')) as Record<string, unknown>;
    assert.deepEqual(checkSchema(event, eventSchema), []);
    assert.deepEqual(await allFiles(root), filesBefore, 'search leaves no file behind');
    const text: string[] = [];
    assert.equal(await run(['search', 'nichtvorhanden', dir, '--lang', 'de'], {}, { out: (t) => text.push(t), err: () => undefined }), 0);
    assert.match(text.join('\n'), /Keine Treffer/u);
    assert.equal(await run(['search', '', '--case', dir], {}, { out: () => undefined, err: () => undefined }), 2);
    assert.equal(await run(['search', 'x', '--limit', '0', '--case', dir], {}, { out: () => undefined, err: () => undefined }), 2);
  });
});

describe('case selectors', () => {
  it('keeps a private list and marks hits in the search', async () => {
    const r = await changeSelectors(dir, 'add', ['CVE-2024-3094', 'evil[.]example', 'Müller', 'Straßensperr*', 'nirgends']);
    assert.equal(r.added?.length, 5);
    if (process.platform !== 'win32') assert.equal((await stat(join(dir, 'selectors.json'))).mode & 0o777, 0o600);
    const again = await changeSelectors(dir, 'add', ['cve-2024-3094']);
    assert.equal(again.added?.length, 0);
    const collection = await loadCollection([dir]);
    const index = await CollectionIndex.build(collection.captures);
    try {
      const hit = index.search('angriff', 10, collection.selectors)[0];
      assert.deepEqual(hit?.selectors.map((s) => s.value), ['CVE-2024-3094', 'evil.example']);
      const byS = index.selectorHits(collection.selectors);
      assert.equal(byS.get(collection.selectors.find((s) => s.value === 'Straßensperr*') as never)?.size, 1);
      assert.equal(byS.get(collection.selectors.find((s) => s.value === 'nirgends') as never)?.size, 0);
    } finally {
      index.close();
    }
    // The case itself stays complete: the list is not a capture.
    const out: string[] = [];
    assert.equal(await run(['case', 'check', dir, '--no-trusted-list', '--lang', 'en'], {}, { out: (t) => out.push(t), err: (t) => out.push(t) }), 0, out.join('\n'));
  });

  it('removes values and reports unknown ones through the command line', async () => {
    const out: string[] = [];
    const code = await run(['case', 'selectors', dir, 'remove', 'nirgends', 'gibtsnicht', '--lang', 'en'], {}, { out: (t) => out.push(t), err: (t) => out.push(t) });
    assert.equal(code, 1);
    assert.match(out.join('\n'), /1 selector\(s\) removed/u);
    assert.match(out.join('\n'), /Not in the list: gibtsnicht/u);
    assert.equal(await run(['case', 'selectors', dir, 'add'], {}, { out: () => undefined, err: () => undefined }), 2);
  });
});

describe('case report data', () => {
  it('lists every capture with hash and selector hits, and the strictest marking source', async () => {
    const input = await caseReportInput(dir, { locale: 'en', now: new Date(Date.UTC(2026, 11, 14, 9)) });
    assert.equal(input.check.ok, true, JSON.stringify(input.check));
    assert.equal(input.captures.length, 50);
    assert.ok(input.captures.every((c) => /^[0-9a-f]{64}$/u.test(c.manifestSha256)));
    assert.ok(input.captures.some((c) => c.tlp === 'TLP:AMBER'));
    const cve = input.selectors.find((s) => s.value === 'CVE-2024-3094');
    assert.equal(cve?.rows.length, 1);
    const row = input.captures[(cve?.rows[0] as number) - 1];
    assert.equal(row?.url, 'https://example.com/7');
    assert.ok(row?.selectors.includes('evil[.]example'));
    const muenchen = input.captures.find((c) => c.url === 'https://example.com/12');
    assert.ok(muenchen?.title.includes('\uE000'), 'selector words marked in the title');
    assert.equal(input.events.length, 51);
  });

  it('shows the role of each case step in both languages', async () => {
    const small = join(root, 'role-case');
    await initCase(small, { actor: 'Kim', performerRole: 'examiner', now: new Date(Date.UTC(2026, 11, 14, 8)) });
    const input = await caseReportInput(small, { locale: 'en', now: new Date(Date.UTC(2026, 11, 14, 9)) });
    assert.equal(input.events[0]?.performerRole, 'examiner');
    assert.ok(caseReportHtml(input).includes('(Kim; role: examiner – checks or analyses)'));
    const de = await caseReportInput(small, { locale: 'de', now: new Date(Date.UTC(2026, 11, 14, 9)) });
    assert.ok(caseReportHtml(de).includes('(Kim; Rolle: examiner – prüft oder wertet aus)'));
  });

  it('starts the browser for the report with the proxy of the run', async () => {
    const small = join(root, 'proxy-case');
    await initCase(small, { now: new Date(Date.UTC(2026, 11, 14, 8)) });
    const proxy = { host: '127.0.0.1', port: 9050 };
    let seen: unknown = 'not started';
    const stop = new Error('browser start stopped by the test');
    await assert.rejects(
      writeCaseReport(small, {
        locale: 'en',
        validator: { kind: 'none', label: '', check: () => Promise.resolve('error' as const) },
        proxy,
        launch: (_chrome, p) => {
          seen = p;
          return Promise.reject(stop);
        },
      }),
      (error) => error === stop,
    );
    assert.deepEqual(seen, proxy);
    assert.deepEqual(await readdir(small).then((n) => n.filter((x) => x.startsWith('case-report_'))), [], 'no report file without a browser');
  });
});
