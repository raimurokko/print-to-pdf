/**
 * What: Tests for checking saved capture folders again.
 * Why: The check must notice missing, changed and extra files and a
 *   time-stamp that does not belong to the manifest, and never write.
 * Security/quality: Works on a temporary folder made with the real writer;
 *   includes a manifest that tries to point outside the folder.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdtemp, readdir, readFile, rm, stat, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { captureFolders, checkFolder } from '../src/check.ts';
import type { Validator } from '../src/validate.ts';
import { packBundle, rebuildIndex, saveBundle } from '../src/writer.ts';

const date = new Date('2026-12-12T09:30:15Z');
const capture: Capture = {
  pdf: Uint8Array.of(1, 2, 3), sha256: '', suggestedName: 'a.pdf', baseName: 'a', url: 'https://example.com/a', finalUrl: 'https://example.com/a',
  title: 'A', retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, 3), notes: [],
  docInfo: buildPdfDocumentInfo({ url: 'https://example.com/a', title: 'A', retrievedAt: date, offsetMinutes: 60 }),
};

describe('checkFolder', () => {
  let root = '';
  after(async () => {
    if (root !== '') await rm(root, { recursive: true, force: true });
  });

  it('accepts an untouched folder and reports every kind of change', async () => {
    root = await mkdtemp(join(tmpdir(), 'ptp-check-'));
    const saved = await saveBundle(root, capture, {
      pdf: capture.pdf,
      pdfa: { target: '2u', validated: false },
      tlp: 'TLP:CLEAR',
      article: new TextEncoder().encode('# A\n'),
      makeRecord: (id, files) => evidenceForCapture(capture, { id, files, source: 'cli' }),
    });
    assert.deepEqual(await captureFolders(root), [saved.folder]);
    assert.deepEqual(await captureFolders(saved.folder), [saved.folder]);

    const seen: string[] = [];
    const validator: Validator = { kind: 'docker', label: 'test', check: (_pdf, flavour) => (seen.push(flavour), Promise.resolve('pass' as const)) };
    const good = await checkFolder(saved.folder, validator);
    assert.equal(good.ok, true);
    assert.equal(good.checkedFiles, 3);
    assert.deepEqual(good.timestamp, { status: 'none' });
    assert.deepEqual(seen, ['2u']);

    const before = (await stat(join(saved.folder, 'manifest.json'))).mtimeMs;
    await writeFile(join(saved.folder, 'a.md'), '# B\n');
    await unlink(join(saved.folder, 'a.json'));
    await writeFile(join(saved.folder, 'extra.txt'), 'x');
    // Older captures used "manifest.json.tsr"; it must still be found.
    await writeFile(join(saved.folder, 'manifest.json.tsr'), await readFile(new URL('../../core/test/fixtures/digicert-hello.tsr', import.meta.url)));
    const bad = await checkFolder(saved.folder);
    assert.equal(bad.ok, false);
    assert.deepEqual(bad.changed, ['a.md']);
    assert.deepEqual(bad.missing, ['a.json']);
    assert.deepEqual(bad.unlisted, ['extra.txt']);
    assert.equal(bad.timestamp.status, 'invalid');
    assert.equal((await stat(join(saved.folder, 'manifest.json'))).mtimeMs, before);
  });

  it('lists the capture log in the manifest, so a change to it is found', async () => {
    const out = await mkdtemp(join(tmpdir(), 'ptp-log-'));
    try {
      const saved = await saveBundle(out, capture, {
        pdf: capture.pdf,
        pdfa: { target: '2u', validated: false },
        tlp: 'TLP:CLEAR',
        makeRecord: (id, files) => evidenceForCapture(capture, { id, files, source: 'cli' }),
        makeLog: (id) => new TextEncoder().encode(`{"id":"${id}"}\n`),
      });
      const entry = saved.files.find((f) => f.path === 'capture-log.json');
      assert.equal(entry?.role, 'capture-log');
      assert.equal(entry?.mediaType, 'application/json');
      assert.equal((await checkFolder(saved.folder)).ok, true);
      await writeFile(join(saved.folder, 'capture-log.json'), '{}\n');
      assert.deepEqual((await checkFolder(saved.folder)).changed, ['capture-log.json']);
    } finally {
      await rm(out, { recursive: true, force: true });
    }
  });

  it('packs a capture into a ZIP that checks and indexes like a folder', async () => {
    const out = await mkdtemp(join(root, 'zip-'));
    const saved = await saveBundle(out, capture, {
      pdf: capture.pdf,
      pdfa: { target: '2u', validated: false },
      tlp: 'TLP:CLEAR',
      makeRecord: (id, files) => evidenceForCapture(capture, { id, files, source: 'cli' }),
    });
    const zipPath = await packBundle(saved);
    assert.deepEqual((await readdir(out)).sort(), [`${saved.id}.zip`, 'index.jsonl']);
    assert.deepEqual(await captureFolders(out), [zipPath]);
    const r = await checkFolder(zipPath);
    assert.equal(r.ok, true);
    assert.equal(r.id, saved.id);
    assert.equal(r.checkedFiles, 2);
    assert.deepEqual((await rebuildIndex(out)).entries, 1);
  });

  it('refuses manifest entries that point outside the folder', async () => {
    const folder = join(root, '2026-12-12_110000_evil__ptp');
    await (await import('node:fs/promises')).mkdir(folder);
    await writeFile(join(folder, 'manifest.json'), JSON.stringify({ schema: 'print-to-pdf/bundle', files: [{ path: '../secret', sha256: 'x', sizeBytes: 1 }, { path: '/etc/hosts' }] }));
    const r = await checkFolder(folder);
    assert.equal(r.ok, false);
    assert.deepEqual(r.changed, ['../secret', '/etc/hosts']);
    assert.deepEqual(await readdir(folder), ['manifest.json']);
    const notOurs = join(root, '2026-12-12_110001_x__ptp');
    await (await import('node:fs/promises')).mkdir(notOurs);
    assert.match((await checkFolder(notOurs)).problem ?? '', /manifest\.json/u);
  });
});

describe('openCapture on ZIPs', () => {
  it('lists entries outside the capture folder so the check reports them', async () => {
    const { buildZip } = await import('../src/zip.ts');
    const { openCapture } = await import('../src/check.ts');
    const dir = await mkdtemp(join(tmpdir(), 'ptp-zipx-'));
    const id = '2026-12-12_103015_a__ptp';
    const path = join(dir, `${id}.zip`);
    await writeFile(path, await buildZip([
      { name: `${id}/manifest.json`, data: new TextEncoder().encode('{}'), deflate: true },
      { name: 'other/evil.pdf', data: Uint8Array.of(1), deflate: false },
      { name: `${id}/deeper/x`, data: Uint8Array.of(1), deflate: false },
    ], new Date()));
    const source = await openCapture(path);
    assert.deepEqual(source.names, [`(zip) ${id}/deeper/x`, '(zip) other/evil.pdf', 'manifest.json']);
    assert.equal(await source.read('../other/evil.pdf'), undefined);
    await rm(dir, { recursive: true, force: true });
  });
});
