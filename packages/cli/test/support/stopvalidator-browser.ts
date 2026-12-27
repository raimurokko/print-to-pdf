/**
 * What: Takes the place of src/browser.ts in a run of stopvalidator.ts: the
 *   real module, but starting the browser gives a stand-in that prints a
 *   tiny PDF. If the plan says so, the installed Chrome is really started.
 * Why: The usual tests have no browser. How a browser is ended on a signal
 *   still matters: puppeteer has handlers of its own for the same signals,
 *   and one of them ends the tool at once. So the stand-in is a real process
 *   started by the same function puppeteer uses, with the same handlers.
 * Security/quality: Test fixture only. The process is "cat", which ends by
 *   itself when the run is gone. Everything that uses the browser is real.
 */
import { writeFileSync } from 'node:fs';
import { launch } from '@puppeteer/browsers';
import type { Browser } from 'puppeteer-core';
import { launchChrome as launchReal } from '../../src/browser.ts';
import { BROWSER_MARK, pageLoads, REAL_CHROME } from './stopvalidator-child.ts';

export * from '../../src/browser.ts';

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

/**
 * What: Starts the stand-in, or Chrome itself, and notes its process id.
 * Why: See the module comment.
 * Security/quality: Once the process has ended, every use of the stand-in
 *   fails, as with a real browser; only so does a run without its browser
 *   show what it really does.
 */
export async function launchChrome(...args: Parameters<typeof launchReal>): Promise<Browser> {
  if (REAL_CHROME) {
    const chrome = await launchReal(...args);
    writeFileSync(BROWSER_MARK, String(chrome.process()?.pid));
    return chrome;
  }
  const started = launch({ executablePath: '/bin/cat', args: [] });
  writeFileSync(BROWSER_MARK, String(started.nodeProcess.pid));
  let gone = false;
  void started.hasClosed().then(() => (gone = true));
  /** Gives an answer, unless the browser is gone. */
  const answer = async <T>(value: T): Promise<T> => {
    if (gone) throw new Error('Protocol error: Target closed');
    return value;
  };
  let url = 'about:blank';
  const session = {
    send: async (method: string) =>
      answer(method === 'Page.getNavigationHistory' ? { currentIndex: 0, entries: [{ url, title: 'Test page' }] } : method === 'Page.printToPDF' ? { data: Buffer.from(MINI_PDF, 'latin1').toString('base64') } : {}),
  };
  const page = {
    setDefaultTimeout: () => undefined,
    setDefaultNavigationTimeout: () => undefined,
    on: () => undefined,
    goto: async (to: string) => {
      await pageLoads();
      url = to;
      return answer({ status: () => 200, headers: () => ({}) });
    },
    waitForNetworkIdle: () => answer(undefined),
    evaluate: () => answer(undefined),
    createCDPSession: () => answer(session),
    setJavaScriptEnabled: () => answer(undefined),
    setRequestInterception: () => answer(undefined),
    setContent: () => answer(undefined),
    pdf: () => answer(new Uint8Array(Buffer.from(MINI_PDF, 'latin1'))),
  };
  const context = { newPage: () => answer(page), close: () => answer(undefined) };
  return {
    createBrowserContext: () => answer(context),
    userAgent: () => answer('stand-in'),
    version: () => answer('stand-in'),
    process: () => started.nodeProcess,
    close: () => started.close(),
  } as unknown as Browser;
}
