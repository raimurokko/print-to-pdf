/**
 * What: Tests for link-list parsing, option reading, capture folders, the
 *   index and the run's usage errors (without starting a browser).
 * Why: These parts decide what is saved where; they must be correct without
 *   a network.
 * Security/quality: Writing is tested in a temporary folder, never in the
 *   real Downloads folder.
 */
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import {
  evidenceForCapture, sha256Hex, type Capture, type EvidenceFile, type EvidenceRecord, type Manifest,
} from '@print-to-pdf/core';
import { parseLinkList } from '../src/link-list.ts';
import { homedir } from 'node:os';
import { OptionError, readOptions, resolveOutDir } from '../src/options.ts';
import { EXIT, run } from '../src/run.ts';
import { rebuildIndex, saveBundle } from '../src/writer.ts';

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
  it('chooses the output folder: --out, then PRINT_TO_PDF_OUT, then ~/Downloads', () => {
    assert.equal(readOptions(['x'], {}).outDir, join(homedir(), 'Downloads'));
    assert.equal(readOptions(['x'], { PRINT_TO_PDF_OUT: '/data/env' }).outDir, '/data/env');
    assert.equal(readOptions(['--out', '/data/arg', 'x'], { PRINT_TO_PDF_OUT: '/data/env' }).outDir, '/data/arg');
    assert.equal(readOptions(['-o', 'rel/dir', 'x'], {}, '/work').outDir, '/work/rel/dir');
    assert.equal(readOptions(['x'], { PRINT_TO_PDF_OUT: '  ' }).outDir, join(homedir(), 'Downloads'));
  });
  it('expands ~ in folders', () => {
    assert.equal(resolveOutDir('~/Belege', '/work', '/home-x'), '/home-x/Belege');
    assert.equal(resolveOutDir('~', '/work', '/home-x'), '/home-x');
    assert.equal(resolveOutDir('a/../b', '/work', '/home-x'), '/work/b');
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
  });
  const make = (c: Capture) => (id: string, files: readonly EvidenceFile[]) =>
    evidenceForCapture(c, { id, files, source: 'cli', tlp: 'TLP:AMBER' });

  it('writes a folder with PDF, JSON and manifest, never overwrites, keeps the index', async () => {
    folder = await mkdtemp(join(tmpdir(), 'ptp-test-'));
    const c1 = capture([1, 2, 3]);
    const c2 = capture([4, 5, 6]);
    const first = await saveBundle(folder, c1, 'TLP:AMBER', make(c1));
    const second = await saveBundle(folder, c2, 'TLP:AMBER', make(c2));
    assert.equal(first.id, '2026-12-12_103015_a__ptp');
    assert.equal(second.id, '2026-12-12_103015_a (1)__ptp');
    assert.deepEqual((await readdir(join(folder, first.id))).sort(), ['a.json', 'a.pdf', 'manifest.json']);
    assert.deepEqual([...(await readFile(join(folder, first.id, 'a.pdf')))], [1, 2, 3]);

    const manifest = JSON.parse(await readFile(join(folder, first.id, 'manifest.json'), 'utf8')) as Manifest;
    assert.equal(manifest.tlp, 'TLP:AMBER');
    const jsonBytes = await readFile(join(folder, first.id, 'a.json'));
    assert.deepEqual(manifest.files.map((f) => f.path), ['a.pdf', 'a.json']);
    assert.equal(manifest.files[1]?.sha256, await sha256Hex(jsonBytes));
    const record = JSON.parse(jsonBytes.toString('utf8')) as EvidenceRecord;
    assert.equal(record.files[0]?.sha256, await sha256Hex(new Uint8Array([1, 2, 3])));
    assert.equal(record.marking.tlp, 'TLP:AMBER');

    const index = (await readFile(join(folder, 'index.jsonl'), 'utf8')).trimEnd().split('\n');
    assert.equal(index.length, 2);
    assert.equal((JSON.parse(index[1]!) as { id: string }).id, second.id);

    await mkdir(join(folder, '2026-12-12_110000_kaputt__ptp'));
    await mkdir(join(folder, 'Fremder Ordner'));
    await writeFile(join(folder, 'index.jsonl'), '');
    const rebuilt = await rebuildIndex(folder);
    assert.equal(rebuilt.entries, 2);
    assert.deepEqual(rebuilt.incomplete, ['2026-12-12_110000_kaputt__ptp']);
    assert.equal((await readFile(join(folder, 'index.jsonl'), 'utf8')).trimEnd().split('\n').length, 2);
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
});
