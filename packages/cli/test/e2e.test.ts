/**
 * What: End-to-end test with a real browser: saves a page from a local test
 *   server with the command line, then checks the folder with "validate".
 * Why: The unit tests never start Chrome; this one shows that the whole
 *   path works on each operating system in continuous integration, up to
 *   the case report, which the same browser prints.
 * Security/quality: Runs only when PTP_E2E=1 (it needs Chrome). Nothing
 *   leaves the computer: the page comes from 127.0.0.1, time servers, ad
 *   lists and time-stamps are switched off.
 */
import assert from 'node:assert/strict';
import { readdir, readFile, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { run } from '../src/run.ts';

const PAGE = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Test page for print-to-pdf</title>' +
  '<meta property="article:published_time" content="2026-12-01T10:00:00Z"></head>' +
  '<body><article><h1>Test page</h1><p>' + 'This is a paragraph of the end-to-end test. '.repeat(40) + '</p></article></body></html>';

describe('end to end with a real browser', { skip: process.env['PTP_E2E'] !== '1' }, () => {
  it('saves a page and the saved folder checks out', async () => {
    const server = createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(PAGE);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/article`;
    const dir = await mkdtemp(join(tmpdir(), 'ptp-e2e-'));
    const out: string[] = [];
    const io = { out: (t: string) => out.push(t), err: (t: string) => out.push(t) };
    try {
      const links = join(dir, 'links.txt');
      await writeFile(links, `${url}\n`);
      const saved = await run(
        [links, '--out', join(dir, 'out'), '--lang', 'en', '--pdfa-check', 'off', '--no-time-sync', '--no-timestamp', '--no-adblock', '--collector', 'ci'],
        {},
        io,
      );
      assert.equal(saved, 0, out.join('\n'));
      const folders = (await readdir(join(dir, 'out'))).filter((n) => n.endsWith('__ptp'));
      assert.equal(folders.length, 1);
      const files = await readdir(join(dir, 'out', folders[0] as string));
      for (const name of ['manifest.json', 'capture-log.json', 'capture-report.md']) assert.ok(files.includes(name), name);
      const checked = await run(['validate', join(dir, 'out'), '--lang', 'en', '--pdfa-check', 'off', '--no-trusted-list'], {}, io);
      assert.equal(checked, 0, out.join('\n'));
      // A case with this capture gets a case report: a PDF made by the same
      // browser, written into the case folder.
      const caseDir = join(dir, 'case');
      assert.equal(await run(['case', 'init', caseDir, '--title', 'E2E', '--no-timestamp'], {}, io), 0, out.join('\n'));
      assert.equal(await run(['case', 'add', caseDir, join(dir, 'out', folders[0] as string), '--no-timestamp', '--no-trusted-list'], {}, io), 0, out.join('\n'));
      assert.equal(await run(['case', 'selectors', caseDir, 'add', 'paragraph'], {}, io), 0, out.join('\n'));
      assert.equal(await run(['case', 'report', caseDir, '--lang', 'en', '--pdfa-check', 'off', '--no-trusted-list'], {}, io), 0, out.join('\n'));
      const report = (await readdir(caseDir)).find((n) => n.startsWith('case-report_') && n.endsWith('.pdf')) as string;
      assert.ok(report !== undefined, out.join('\n'));
      assert.equal((await readFile(join(caseDir, report))).subarray(0, 5).toString('latin1'), '%PDF-');
    } finally {
      server.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});
