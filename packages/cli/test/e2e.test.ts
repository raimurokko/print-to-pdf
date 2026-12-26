/**
 * What: End-to-end test with a real browser: saves a page from a local test
 *   server with the command line, then checks the folder with "validate".
 * Why: The unit tests never start Chrome; this one shows that the whole
 *   path works on each operating system in continuous integration, up to
 *   the case report, which the same browser prints.
 * Security/quality: Runs only when PTP_E2E=1 (it needs Chrome). Nothing
 *   leaves the computer: the page comes from 127.0.0.1, time servers, ad
 *   lists and time-stamps are switched off. The proxy case uses a local
 *   test proxy and a ".invalid" name, so it also shows that no name is
 *   resolved outside the proxy.
 */
import { OWN_CONFIG_DIR, realHomeOnWindows } from './support/ownhome.ts';
import assert from 'node:assert/strict';
import { readdir, readFile, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { run } from '../src/run.ts';
import { startSocksServer } from './socks-server.ts';

const PAGE = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Test page for print-to-pdf</title>' +
  '<meta property="article:published_time" content="2026-12-01T10:00:00Z"></head>' +
  '<body><article><h1>Test page</h1><p>' + 'This is a paragraph of the end-to-end test. '.repeat(40) + '</p></article></body></html>';

const LIVE = process.env['PTP_E2E'] === '1';
if (LIVE) realHomeOnWindows();
// The environment of every run(): never empty, or the real settings folder
// would be used on Windows, where Chrome needs the real home folder.
const ENV = { PRINT_TO_PDF_CONFIG_DIR: OWN_CONFIG_DIR };

describe('end to end with a real browser', { skip: !LIVE }, () => {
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
        ENV,
        io,
      );
      assert.equal(saved, 0, out.join('\n'));
      const folders = (await readdir(join(dir, 'out'))).filter((n) => n.endsWith('__ptp'));
      assert.equal(folders.length, 1);
      const files = await readdir(join(dir, 'out', folders[0] as string));
      for (const name of ['manifest.json', 'capture-log.json', 'capture-report.md']) assert.ok(files.includes(name), name);
      const checked = await run(['validate', join(dir, 'out'), '--lang', 'en', '--pdfa-check', 'off', '--no-trusted-list'], ENV, io);
      assert.equal(checked, 0, out.join('\n'));
      // A case with this capture gets a case report: a PDF made by the same
      // browser, written into the case folder.
      const caseDir = join(dir, 'case');
      assert.equal(await run(['case', 'init', caseDir, '--title', 'E2E', '--no-timestamp'], ENV, io), 0, out.join('\n'));
      assert.equal(await run(['case', 'add', caseDir, join(dir, 'out', folders[0] as string), '--no-timestamp', '--no-trusted-list'], ENV, io), 0, out.join('\n'));
      assert.equal(await run(['case', 'selectors', caseDir, 'add', 'paragraph'], ENV, io), 0, out.join('\n'));
      assert.equal(await run(['case', 'report', caseDir, '--lang', 'en', '--pdfa-check', 'off', '--no-trusted-list'], ENV, io), 0, out.join('\n'));
      const report = (await readdir(caseDir)).find((n) => n.startsWith('case-report_') && n.endsWith('.pdf')) as string;
      assert.ok(report !== undefined, out.join('\n'));
      assert.equal((await readFile(join(caseDir, report))).subarray(0, 5).toString('latin1'), '%PDF-');
    } finally {
      server.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('saves a page through a SOCKS5 proxy, with names resolved only by the proxy', async () => {
    // The page lives at a ".invalid" name, which no resolver can answer: the
    // capture can only work if the browser and the TDM requests hand the
    // name to the proxy. Every request the proxy sees is recorded.
    const hits: string[] = [];
    const server = createServer((req, res) => {
      hits.push(req.url ?? '');
      if (req.url === '/robots.txt') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('User-agent: *\nAllow: /\n');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(PAGE);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    const proxy = await startSocksServer((host) => (host === 'beleg.invalid' ? { host: '127.0.0.1', port } : undefined));
    const dir = await mkdtemp(join(tmpdir(), 'ptp-e2e-proxy-'));
    const out: string[] = [];
    const io = { out: (t: string) => out.push(t), err: (t: string) => out.push(t) };
    try {
      const links = join(dir, 'links.txt');
      await writeFile(links, 'http://beleg.invalid/article\n');
      // Time sync stays on: on the proxy path it must be skipped, not tried.
      const saved = await run(
        [links, '--out', join(dir, 'out'), '--lang', 'en', '--pdfa-check', 'off', '--no-timestamp', '--no-adblock', '--no-wacz', '--collector', 'ci', '--proxy', `socks5://127.0.0.1:${proxy.port}`],
        ENV,
        io,
      );
      assert.equal(saved, 0, out.join('\n'));
      assert.match(out.join('\n'), /NTP \(UDP\)|UDP, which cannot pass the proxy/u);
      assert.ok(hits.includes('/article'), hits.join(' '));
      assert.ok(hits.includes('/robots.txt'), hits.join(' '));
      assert.ok(hits.includes('/.well-known/tdmrep.json'), hits.join(' '));
      // Everything the proxy saw was a name, never an address resolved here.
      assert.ok(proxy.requests.length > 0);
      for (const r of proxy.requests) assert.equal(r.addressType, 3, JSON.stringify(r));
      assert.ok(proxy.requests.some((r) => r.host === 'beleg.invalid'));
      const folders = (await readdir(join(dir, 'out'))).filter((n) => n.endsWith('__ptp'));
      assert.equal(folders.length, 1);
      const folder = join(dir, 'out', folders[0] as string);
      const log = JSON.parse(await readFile(join(folder, 'capture-log.json'), 'utf8')) as { settings: Record<string, unknown> };
      assert.equal(log.settings['networkPath'], 'socks5-proxy');
      assert.equal(log.settings['clock'], 'system');
      const records = [];
      for (const name of (await readdir(folder)).filter((n) => n.endsWith('.json'))) {
        const data = JSON.parse(await readFile(join(folder, name), 'utf8')) as { network?: { via?: string; dns?: unknown; hops?: Array<{ remoteAddress?: string }> } };
        if (data.network !== undefined) records.push(data.network);
      }
      assert.equal(records.length, 1);
      assert.equal(records[0]?.via, 'socks5-proxy');
      assert.equal(records[0]?.dns, undefined);
      assert.ok(records[0]?.hops?.every((h) => h.remoteAddress === undefined));
      // The proxy's port is not in the shared files.
      for (const name of await readdir(folder)) {
        if (!name.endsWith('.json') && !name.endsWith('.md')) continue;
        assert.ok(!(await readFile(join(folder, name), 'utf8')).includes(`127.0.0.1:${proxy.port}`), name);
      }
    } finally {
      await proxy.close();
      server.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});
