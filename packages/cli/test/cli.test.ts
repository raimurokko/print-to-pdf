/**
 * What: Tests for link-list parsing, option reading, capture folders, the
 *   index and the run's usage errors (without starting a browser).
 * Why: These parts decide what is saved where; they must be correct without
 *   a network.
 * Security/quality: Writing is tested in a temporary folder, never in the
 *   real Downloads folder.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { after, describe, it } from 'node:test';
import {
  buildPdfDocumentInfo, evidenceForCapture, sha256Hex, type Capture, type EvidenceFile, type EvidenceRecord, type Manifest,
} from '@print-to-pdf/core';
import { parseLinkList } from '../src/link-list.ts';
import { checkSchema } from '../../core/test/schema-check.ts';
import { homedir } from 'node:os';
import { OptionError, readOptions, resolveOutDir } from '../src/options.ts';
import { EXIT, run } from '../src/run.ts';
import { buildPdfA3, settlePdfA2 } from '../src/pdfa.ts';
import { containerArgs, reportVerdict, VERAPDF_IMAGE, type Validator } from '../src/validate.ts';
import { rebuildIndex, saveBundle, type BundleContent } from '../src/writer.ts';

describe('parseLinkList', () => {
  it('reads addresses, skips comments and blank lines, reports bad lines', () => {
    const bom = String.fromCodePoint(0xfeff);
    const list = parseLinkList(`${bom}# Liste\r\nhttps://a.example/x\n\n  https://b.example/y  \nftp://c.example/\nkein link\nhttps://a.example/x\n`);
    assert.deepEqual(list.urls, ['https://a.example/x', 'https://b.example/y']);
    assert.deepEqual(list.skipped, [{ line: 5, text: 'ftp://c.example/' }, { line: 6, text: 'kein link' }]);
  });
});

describe('readOptions', () => {
  it('uses defaults and the language from LANG', () => {
    const o = readOptions(['list.txt'], { LANG: 'en_US.UTF-8' });
    assert.equal(o.input, 'list.txt');
    assert.equal(o.timeoutSeconds, 60);
    assert.equal(o.locale, 'en');
  });
  it('prefers --lang and reads --timeout and --chrome', () => {
    const o = readOptions(['--lang', 'de', '--timeout', '30', '--chrome', '/x/chrome', '-'], { LANG: 'en_US' });
    assert.deepEqual([o.locale, o.timeoutSeconds, o.chromePath, o.input], ['de', 30, '/x/chrome', '-']);
  });
  // Expected paths go through resolve(), so the tests hold on Windows too
  // (where "/data/env" becomes "D:\\data\\env").
  it('chooses the output folder: --out, then PRINT_TO_PDF_OUT, then ~/Downloads', () => {
    assert.equal(readOptions(['x'], {}).outDir, join(homedir(), 'Downloads'));
    assert.equal(readOptions(['x'], { PRINT_TO_PDF_OUT: '/data/env' }).outDir, resolve('/data/env'));
    assert.equal(readOptions(['--out', '/data/arg', 'x'], { PRINT_TO_PDF_OUT: '/data/env' }).outDir, resolve('/data/arg'));
    assert.equal(readOptions(['-o', 'rel/dir', 'x'], {}, '/work').outDir, resolve('/work', 'rel/dir'));
    assert.equal(readOptions(['x'], { PRINT_TO_PDF_OUT: '  ' }).outDir, join(homedir(), 'Downloads'));
  });
  it('expands ~ in folders', () => {
    assert.equal(resolveOutDir('~/Belege', '/work', '/home-x'), resolve('/home-x', 'Belege'));
    assert.equal(resolveOutDir('~', '/work', '/home-x'), resolve('/home-x'));
    assert.equal(resolveOutDir('a/../b', '/work', '/home-x'), resolve('/work', 'b'));
  });
  it('filters adverts by default and can be switched off', () => {
    assert.equal(readOptions(['x'], {}).adblock, true);
    assert.equal(readOptions(['--no-adblock', 'x'], {}).adblock, false);
  });
  it('reads TLP, rating and the index command', () => {
    const o = readOptions(['--tlp', 'amber', '--rating', 'b2', 'x'], {});
    assert.equal(o.tlp, 'TLP:AMBER');
    assert.equal(o.rating?.sourceReliability, 'B');
    assert.equal(readOptions(['x'], {}).tlp, 'TLP:CLEAR');
    assert.equal(readOptions(['x'], {}).command, 'save');
    const idx = readOptions(['index', '/tmp/belege'], {});
    assert.equal(idx.command, 'index');
    assert.equal(idx.input, '/tmp/belege');
    assert.throws(() => readOptions(['--tlp', 'orange', 'x'], {}), OptionError);
    assert.throws(() => readOptions(['--rating', 'Z9', 'x'], {}), OptionError);
  });
  it('rejects bad time limits and unknown options', () => {
    assert.throws(() => readOptions(['--timeout', '2', 'x'], {}), RangeError);
    assert.throws(() => readOptions(['--timeout', 'abc', 'x'], {}), RangeError);
    assert.throws(() => readOptions(['--output-dir', 'x'], {}));
  });
});

describe('saveBundle and rebuildIndex', () => {
  let folder = '';
  after(async () => {
    if (folder !== '') await rm(folder, { recursive: true, force: true });
  });
  const capture = (bytes: number[]): Capture => ({
    pdf: new Uint8Array(bytes),
    sha256: '',
    suggestedName: 'a.pdf',
    baseName: 'a',
    url: 'https://example.com/a',
    finalUrl: 'https://example.com/a',
    title: 'Titel\nzwei',
    retrievedAt: new Date('2026-12-12T09:30:15Z'),
    offsetMinutes: 60,
    pdfaLevel: 'U',
    tlp: 'TLP:AMBER',
    rawPdf: new Uint8Array(bytes),
    notes: [],
    docInfo: buildPdfDocumentInfo({ url: 'https://example.com/a', title: 'Titel', retrievedAt: new Date('2026-12-12T09:30:15Z'), offsetMinutes: 60 }),
  });
  const make = (c: Capture): BundleContent => ({
    pdf: c.pdf,
    pdfa: { target: '2u', validated: false },
    tlp: 'TLP:AMBER',
    makeRecord: (id: string, files: readonly EvidenceFile[]) => evidenceForCapture(c, { id, files, source: 'cli' }),
  });

  it('writes a folder with PDF, JSON and manifest, never overwrites, keeps the index', async () => {
    folder = await mkdtemp(join(tmpdir(), 'ptp-test-'));
    const c1 = capture([1, 2, 3]);
    const c2 = capture([4, 5, 6]);
    const first = await saveBundle(folder, c1, make(c1));
    const stamp = new Uint8Array(await readFile(new URL('../../core/test/fixtures/digicert-hello.tsr', import.meta.url)));
    const second = await saveBundle(folder, c2, {
      ...make(c2),
      article: new TextEncoder().encode('---\ntitle: "a"\n---\n\n# a\n'),
      extras: [{ role: 'screenshot', data: Uint8Array.of(0x89, 0x50) }, { role: 'wacz', data: Uint8Array.of(0x50, 0x4b) }],
      makeRecord: (id, files) => evidenceForCapture(c2, { id, files, source: 'cli', clock: { method: 'nts', server: 'ptbtime1.ptb.de', offsetMs: -2.2, roundTripMs: 37.5 } }),
      makePdfA3: async (json) => ({ bytes: json, pdfa: { target: '3u', validated: false } }),
      stampManifest: async () => ({ response: stamp, genTime: new Date('2026-12-12T20:22:34Z') }),
    });
    assert.equal(second.timestampedAt?.toISOString(), '2026-12-12T20:22:34.000Z');
    assert.equal(second.record.retrieval.clock.method, 'nts');
    assert.equal(first.record.retrieval.clock.method, 'system');
    assert.equal(first.id, '2026-12-12_103015_a__ptp');
    assert.equal(second.id, '2026-12-12_103015_a (1)__ptp');
    assert.deepEqual((await readdir(join(folder, first.id))).sort(), ['a.json', 'a_pdfa2u.pdf', 'manifest.json']);
    assert.deepEqual([...(await readFile(join(folder, first.id, 'a_pdfa2u.pdf')))], [1, 2, 3]);

    const manifest = JSON.parse(await readFile(join(folder, first.id, 'manifest.json'), 'utf8')) as Manifest;
    assert.equal(manifest.tlp, 'TLP:AMBER');
    const jsonBytes = await readFile(join(folder, first.id, 'a.json'));
    assert.deepEqual(manifest.files.map((f) => f.path), ['a_pdfa2u.pdf', 'a.json']);
    assert.equal(manifest.files[1]?.sha256, await sha256Hex(jsonBytes));
    const record = JSON.parse(jsonBytes.toString('utf8')) as EvidenceRecord;
    assert.equal(record.files[0]?.sha256, await sha256Hex(new Uint8Array([1, 2, 3])));
    assert.equal(record.marking.tlp, 'TLP:AMBER');
    assert.deepEqual(record.files[0]?.pdfa, { target: '2u', validated: false });
    assert.deepEqual((await readdir(join(folder, second.id))).sort(), ['a.json', 'a.md', 'a.png', 'a.wacz', 'a_pdfa2u.pdf', 'a_pdfa3u.pdf', 'manifest.json', 'manifest.tsr', 'timestamp-report.md']);
    const manifest2 = JSON.parse(await readFile(join(folder, second.id, 'manifest.json'), 'utf8')) as Manifest;
    assert.deepEqual(manifest2.files.map((f) => f.role), ['evidence-pdf', 'article-markdown', 'screenshot', 'wacz', 'evidence-json', 'evidence-pdfa3']);
    assert.equal(manifest2.files[1]?.mediaType, 'text/markdown');
    assert.deepEqual(second.record.files.map((f) => [f.role, f.derived]), [['evidence-pdf', undefined], ['article-markdown', true], ['screenshot', undefined], ['wacz', undefined]]);
    assert.equal(manifest2.files[5]?.pdfa?.target, '3u');
    assert.equal(manifest2.files[3]?.mediaType, 'application/wacz');

    const index = (await readFile(join(folder, 'index.jsonl'), 'utf8')).trimEnd().split('\n');
    assert.equal(index.length, 2);
    assert.equal((JSON.parse(index[1]!) as { id: string }).id, second.id);
    const stampedAt = (line: string) => (JSON.parse(line) as { timestampedAt?: string }).timestampedAt;
    assert.equal(stampedAt(index[0]!), undefined);
    assert.ok(stampedAt(index[1]!) !== undefined);
    assert.equal(new Date(stampedAt(index[1]!)!).toISOString(), '2026-12-12T20:22:34.000Z');

    await mkdir(join(folder, '2026-12-12_110000_kaputt__ptp'));
    await mkdir(join(folder, 'Fremder Ordner'));
    await writeFile(join(folder, 'index.jsonl'), '');
    const rebuilt = await rebuildIndex(folder);
    assert.equal(rebuilt.entries, 2);
    assert.deepEqual(rebuilt.incomplete, ['2026-12-12_110000_kaputt__ptp']);
    const rebuiltLines = (await readFile(join(folder, 'index.jsonl'), 'utf8')).trimEnd().split('\n');
    assert.equal(rebuiltLines.length, 2);
    const stampedLine = rebuiltLines.find((line) => (JSON.parse(line) as { id: string }).id === second.id) ?? '';
    // The test time-stamp belongs to other bytes, not to this manifest: the
    // rebuilt index must not take its time over.
    assert.ok(stampedLine !== '');
    assert.equal(stampedAt(stampedLine), undefined);
    assert.ok(!(await readdir(folder)).some((n) => n.endsWith('.tmp')));
  });
});

describe('run without browser', () => {
  const collect = () => {
    const out: string[] = [];
    const err: string[] = [];
    return { io: { out: (l: string) => out.push(l), err: (l: string) => err.push(l) }, out, err };
  };
  it('prints help in English', async () => {
    const c = collect();
    assert.equal(await run(['--help'], { LANG: 'en_US' }, c.io), EXIT.ok);
    assert.match(c.out.join('\n'), /^Usage: print-to-pdf/);
  });
  it('asks for a list when none is given', async () => {
    const c = collect();
    assert.equal(await run([], { LANG: 'de_DE' }, c.io), EXIT.usage);
    assert.match(c.err.join('\n'), /Linkliste/);
  });
  it('reports an unreadable file', async () => {
    const c = collect();
    assert.equal(await run(['/nonexistent/list.txt'], {}, c.io), EXIT.usage);
    assert.match(c.err.join('\n'), /kann nicht gelesen werden/);
  });
  it('stops when the list has no valid address', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'ptp-list-'));
    const file = join(dir, 'list.txt');
    await writeFile(file, '# nur Kommentar\nkein link\n');
    const c = collect();
    assert.equal(await run([file], {}, c.io), EXIT.usage);
    assert.match(c.err.join('\n'), /Zeile 2 übersprungen/);
    await rm(dir, { recursive: true, force: true });
  });
  it('writes only JSON lines to standard output with --json', async () => {
    const bad = collect();
    assert.equal(await run(['--json', '--tlp', 'purple', 'x'], {}, bad.io), EXIT.usage);
    assert.deepEqual(bad.out.map((l) => (JSON.parse(l) as { event: string }).event), ['error']);
    const none = collect();
    assert.equal(await run(['--json'], { LANG: 'en_US' }, none.io), EXIT.usage);
    const error = JSON.parse(none.out[0] ?? '{}') as { schema: string; schemaVersion: number; event: string; code: string };
    assert.deepEqual([error.schema, error.schemaVersion, error.event, error.code], ['print-to-pdf/event', 1, 'error', 'usage']);
    assert.equal(none.out.length, 1);
    assert.match(none.err.join('\n'), /link list/u);
    const dir = await mkdtemp(join(tmpdir(), 'ptp-json-'));
    const index = collect();
    assert.equal(await run(['--json', 'index', dir], {}, index.io), EXIT.ok);
    assert.deepEqual(JSON.parse(index.out[0] ?? '{}'), { schema: 'print-to-pdf/event', schemaVersion: 1, event: 'index', folder: dir, entries: 0, incomplete: [] });
    assert.ok(index.err.length > 0);
    const eventSchema = JSON.parse(await readFile(new URL('../../../schema/event-v1.schema.json', import.meta.url), 'utf8')) as Record<string, unknown>;
    for (const line of [...bad.out, ...none.out, ...index.out]) assert.deepEqual(checkSchema(JSON.parse(line), eventSchema), []);
    await rm(dir, { recursive: true, force: true });
  });
});

describe('PDF/A check', () => {
  it('reads the --pdfa-check option', () => {
    assert.equal(readOptions(['x'], {}).pdfaCheck, 'auto');
    assert.equal(readOptions(['--pdfa-check', 'Docker', 'x'], {}).pdfaCheck, 'docker');
    assert.throws(() => readOptions(['--pdfa-check', 'java', 'x'], {}), OptionError);
  });
  it('builds a hardened container command', () => {
    const args = containerArgs('/tmp/abc', '2u');
    for (const flag of ['--network', 'none', '--read-only', '--cap-drop', 'ALL', 'no-new-privileges', 'type=bind,source=/tmp/abc,target=/data,readonly']) {
      assert.ok(args.includes(flag), flag);
    }
    assert.ok(args.includes(VERAPDF_IMAGE));
    assert.match(VERAPDF_IMAGE, /@sha256:[0-9a-f]{64}$/u);
  });
  it('reads veraPDF reports strictly', () => {
    const job = (compliant: unknown) => JSON.stringify({ report: { jobs: [{ validationResult: [{ compliant }] }] } });
    assert.equal(reportVerdict(job(true)), 'pass');
    assert.equal(reportVerdict(job(false)), 'fail');
    assert.equal(reportVerdict(job('true')), 'error');
    assert.equal(reportVerdict('{"report":{"jobs":[]}}'), 'error');
    assert.equal(reportVerdict('nicht json'), 'error');
    assert.equal(reportVerdict(JSON.stringify({ report: { jobs: [{ taskException: { exceptionMessage: 'Java heap space' } }] } })), 'error');
  });
  it('falls back from level A to U and records the validator', async () => {
    const raw = new TextEncoder().encode(MINI_PDF);
    const docInfo = buildPdfDocumentInfo({ url: 'https://example.com/a', title: 'T', retrievedAt: new Date('2026-12-12T09:30:15Z'), offsetMinutes: 60 });
    const c = { pdf: raw, rawPdf: raw, pdfaLevel: 'U', docInfo, baseName: 'a' } as unknown as Capture;
    const seen: string[] = [];
    const validator: Validator = {
      kind: 'docker',
      label: 'veraPDF test',
      check: (_pdf, flavour) => {
        seen.push(flavour);
        return Promise.resolve(flavour !== '2a' && flavour !== '3a' ? 'pass' : 'fail');
      },
    };
    const main = await settlePdfA2(c, validator);
    assert.deepEqual(main.status, { target: '2u', validated: true, validator: 'veraPDF test', result: 'pass' });
    const copy = await buildPdfA3(c, main.level, new TextEncoder().encode('{}'), validator, new TextEncoder().encode('# Artikel'));
    assert.equal(copy.status.target, '3u');
    const copyText = new TextDecoder('latin1').decode(copy.bytes);
    assert.match(copyText, /\/AFRelationship \/Alternative/u);
    assert.match(copyText, /\/AFRelationship \/Data/u);
    assert.match(copyText, /\(a\.md\)/u);
    assert.deepEqual(seen, ['2a', '2u', '3u']);
    const none = await settlePdfA2(c, { kind: 'none', label: '', check: () => Promise.resolve('error') });
    assert.deepEqual(none.status, { target: '2u', validated: false });
    const crashed = await settlePdfA2(c, { kind: 'docker', label: 'x', check: () => Promise.resolve('error') });
    assert.deepEqual(crashed.status, { target: '2u', validated: false });
    assert.equal(crashed.aborted, true);
  });
});

/** Smallest PDF with a classic cross-reference table, for PDF/A building. */
const MINI_PDF = [
  '%PDF-1.4',
  '1 0 obj <</Type /Catalog /Pages 2 0 R>> endobj',
  '2 0 obj <</Type /Pages /Kids [] /Count 0>> endobj',
  'xref',
  '0 3',
  '0000000000 65535 f ',
  '0000000009 00000 n ',
  '0000000056 00000 n ',
  'trailer <</Size 3 /Root 1 0 R>>',
  'startxref',
  '106',
  '%%EOF',
  '',
].join('\n');
