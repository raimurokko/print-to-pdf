/**
 * What: Tests for link-list parsing, option reading, collision-safe writing
 *   and the run's usage errors (without starting a browser).
 * Why: These parts decide what is saved where; they must be correct without
 *   a network.
 * Security/quality: Writing is tested in a temporary folder, never in the
 *   real Downloads folder.
 */
import assert from 'node:assert/strict';
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { buildEvidenceRecord } from '@print-to-pdf/core';
import { parseLinkList } from '../src/link-list.ts';
import { homedir } from 'node:os';
import { readOptions, resolveOutDir } from '../src/options.ts';
import { EXIT, run } from '../src/run.ts';
import { saveCapture } from '../src/writer.ts';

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
  it('rejects bad time limits and unknown options', () => {
    assert.throws(() => readOptions(['--timeout', '2', 'x'], {}), RangeError);
    assert.throws(() => readOptions(['--timeout', 'abc', 'x'], {}), RangeError);
    assert.throws(() => readOptions(['--output-dir', 'x'], {}));
  });
});

describe('saveCapture', () => {
  let folder = '';
  after(async () => {
    if (folder !== '') await rm(folder, { recursive: true, force: true });
  });
  const record = (name: string) =>
    buildEvidenceRecord({
      url: 'https://example.com/a', retrievedAt: new Date(), pdfFileName: name,
      pdfSha256: 'a'.repeat(64), pdfSizeBytes: 3, source: 'cli',
    });

  it('writes PDF and JSON and never overwrites', async () => {
    folder = await mkdtemp(join(tmpdir(), 'ptp-test-'));
    const first = await saveCapture(folder, 'a.pdf', new Uint8Array([1, 2, 3]), record);
    const second = await saveCapture(folder, 'a.pdf', new Uint8Array([4, 5, 6]), record);
    await writeFile(join(folder, 'b-orphan.json'), '{}');
    const third = await saveCapture(folder, 'b-orphan.pdf', new Uint8Array([7]), record);
    assert.deepEqual(first, { pdfName: 'a.pdf', jsonName: 'a.json' });
    assert.deepEqual(second, { pdfName: 'a (1).pdf', jsonName: 'a (1).json' });
    assert.equal(third.pdfName, 'b-orphan (1).pdf');
    assert.deepEqual([...(await readFile(join(folder, 'a.pdf')))], [1, 2, 3]);
    const json = JSON.parse(await readFile(join(folder, 'a (1).json'), 'utf8')) as { pdf: { fileName: string } };
    assert.equal(json.pdf.fileName, 'a (1).pdf');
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
