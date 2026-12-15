/**
 * What: Starts the installed Chrome without a window and captures single
 *   pages in it.
 * Why: Uses the browser already on the machine instead of downloading one,
 *   and drives it through the same protocol as the browser extension.
 * Security/quality: Each page is opened in its own, empty browser context
 *   (no cookies, no storage shared between sites) and closed afterwards.
 *   The temporary profile is deleted when the browser closes. Nothing of the
 *   user's own Chrome profile is used.
 */
import puppeteer, { type Browser, type Page } from 'puppeteer-core';
import { capturePage, StepLog, type Capture, type CdpSend, type Locale, type TlpLabel } from '@print-to-pdf/core';
import type { FiltersEngine } from '@ghostery/adblocker';
import { blockRequests, hideAdElements } from './adblock.ts';
import { NetworkRecorder, type EventSession, type Exchange } from './warc.ts';
import { NetworkWatcher } from './netevidence.ts';
import type { RawNetwork } from '@print-to-pdf/core';
import { chromeProxyArgs, type Proxy } from './netpath.ts';

/** Most scroll steps used to trigger lazy loading on long pages. */
const MAX_SCROLL_STEPS = 40;

/**
 * Script that scrolls down one screen at a time and back to the top, so that
 * images and blocks loaded on scrolling are present before printing.
 */
const SCROLL_SCRIPT = `(async (maxSteps) => {
  const pause = () => new Promise((resolve) => setTimeout(resolve, 150));
  for (let step = 0; step < maxSteps; step += 1) {
    const before = window.scrollY;
    window.scrollBy(0, window.innerHeight);
    await pause();
    if (window.scrollY === before) break;
  }
  window.scrollTo(0, 0);
  await pause();
})(${MAX_SCROLL_STEPS})`;

/**
 * What: Launches Chrome in headless mode, optionally with every request
 *   going through a SOCKS5 proxy.
 * Why: Without a path, puppeteer finds the installed stable Google Chrome.
 *   With a proxy, the page's servers see the proxy's address instead of
 *   the user's.
 * Security/quality: No extra command-line switches that weaken the browser
 *   (no disabled sandbox, no disabled web security). The proxy switches
 *   also close local DNS, WebRTC and QUIC as ways around the proxy (see
 *   chromeProxyArgs).
 */
export async function launchChrome(chromePath?: string, proxy?: Proxy): Promise<Browser> {
  const args = proxy === undefined ? [] : chromeProxyArgs(proxy);
  return chromePath === undefined
    ? puppeteer.launch({ channel: 'chrome', headless: true, args })
    : puppeteer.launch({ executablePath: chromePath, headless: true, args });
}

/** Error with a text meant for the user. */
export class PageError extends Error {
  override readonly name = 'PageError';
}

/**
 * What: Runs a step on the page again if the page moved on to another
 *   address while the step ran ("Execution context was destroyed").
 * Why: Some sites forward the reader by script shortly after loading (for
 *   example to a regional edition). The step then belongs to the new page.
 * Security/quality: One second try only, after the new page has settled;
 *   capturePage reads the final address itself and refuses a page that keeps
 *   changing, so no wrong address can end up in the evidence.
 */
async function onSettledPage<T>(page: Page, step: () => Promise<T>): Promise<T> {
  try {
    return await step();
  } catch (error) {
    if (!/execution context was destroyed|navigat/iu.test((error as Error).message)) throw error;
    await page.waitForNavigation({ waitUntil: 'load' }).catch(() => undefined);
    await settle(page);
    return step();
  }
}

/**
 * What: Waits until the page and its late network requests have settled.
 * Why: News pages keep loading ads and trackers forever; waiting for full
 *   network silence would often time out, so this waits a limited time.
 * Security/quality: Never throws; the page is printed as it is when the
 *   short wait ends.
 */
async function settle(page: Page): Promise<void> {
  await page.waitForNetworkIdle({ idleTime: 500, timeout: 8_000 }).catch(() => undefined);
}

/** Result of one page: the capture and what the ad filter did. */
export interface PageResult {
  readonly capture: Capture;
  readonly blockedRequests: number;
  readonly hiddenElements: boolean;
  /** Recorded network answers, if a web archive was asked for. */
  readonly exchanges?: readonly Exchange[];
  /** Answers left out of the recording (size limits, missing bodies). */
  readonly skippedAnswers?: number;
  /** Redirects, server address, headers, TLS and DNS (before redaction). */
  readonly network?: RawNetwork;
  /**
   * Header fields of the page's own answer, read for the TDMRep check
   * even without network facts; never written to the record as a whole.
   */
  readonly mainHeaders?: Readonly<Record<string, string>>;
}

/**
 * What: Loads one address in a fresh context and captures it.
 * Why: One isolated run per address keeps captures independent. With a
 *   filter engine, adverts and trackers are blocked while loading and
 *   leftover ad boxes are hidden before printing.
 * Security/quality: HTTP errors (4xx, 5xx) are reported instead of saving an
 *   error page as evidence. The context is closed in every case.
 */
export async function capturePageAt(
  browser: Browser,
  url: string,
  options: {
    readonly locale: Locale;
    readonly tlp?: TlpLabel;
    readonly timeoutMs: number;
    readonly httpError: (status: number) => string;
    readonly filters?: FiltersEngine;
    /** Clock for the retrieval time, already corrected by a time server. */
    readonly now?: () => Date;
    /** Script that reads article text and page facts (see core). */
    readonly extractor?: string;
    readonly mhtml?: boolean;
    readonly screenshot?: boolean;
    /** Record all network answers for a web archive (WACZ). */
    readonly wacz?: boolean;
    /** Collect network facts of the main page (redirects, server, TLS, DNS). */
    readonly network?: boolean;
    /** The page is loaded through a proxy: no own DNS query, no server address. */
    readonly viaProxy?: boolean;
    /** Step log of this capture (see capture-log.json). */
    readonly log?: StepLog;
  },
): Promise<PageResult> {
  // Every step is written to the capture log (if one is kept), so the
  // procedure can be followed and repeated later.
  const log = options.log ?? new StepLog(options.now);
  const context = await log.run('open-browser-context', () => browser.createBrowserContext());
  try {
    const page = await context.newPage();
    page.setDefaultTimeout(options.timeoutMs);
    page.setDefaultNavigationTimeout(options.timeoutMs);
    const filtersEngine = options.filters;
    const stats =
      filtersEngine === undefined
        ? (log.skip('ad-filter', 'off'), { blockedRequests: 0 })
        : await log.run('ad-filter', () => blockRequests(page, filtersEngine), () => 'network rules on');
    // Recording starts before the page is opened, so the main document is
    // part of the archive.
    const recorder = options.wacz === true ? await NetworkRecorder.start((await page.createCDPSession()) as unknown as EventSession) : undefined;
    const watcher = options.network === true ? await NetworkWatcher.start((await page.createCDPSession()) as unknown as EventSession) : undefined;
    const response = await log.run('load-page', () => page.goto(url, { waitUntil: 'load' }), (r) => `HTTP ${r?.status() ?? 0}`);
    const status = response?.status() ?? 0;
    const mainHeaders = response?.headers();
    if (status >= 400) throw new PageError(options.httpError(status));
    await log.run('wait-for-quiet-network', () => settle(page));
    await log.run('scroll-for-lazy-content', async () => {
      await onSettledPage(page, () => page.evaluate(SCROLL_SCRIPT));
      await settle(page);
    });
    const session = await page.createCDPSession();
    const filters = options.filters;
    const hiddenElements =
      filters === undefined
        ? (log.skip('hide-ad-boxes', 'off'), false)
        : await log.run('hide-ad-boxes', () => onSettledPage(page, () => hideAdElements(page, session, filters)), (h) => (h ? 'ad boxes hidden' : 'nothing to hide'));
    const send: CdpSend = (method, params) => session.send(method as never, params as never);
    const capture = await log.run(
      'print-and-read-page',
      () =>
        capturePage(send, {
          requestedUrl: url,
          locale: options.locale,
          ...(options.tlp === undefined ? {} : { tlp: options.tlp }),
          ...(options.now === undefined ? {} : { now: options.now }),
          ...(options.extractor === undefined ? {} : { extractor: options.extractor }),
          ...(options.mhtml === true ? { mhtml: true } : {}),
          ...(options.screenshot === true ? { screenshot: true } : {}),
        }),
      (c) => `PDF ${c.pdf.byteLength} bytes${c.mhtml === undefined ? '' : ', MHTML'}${c.screenshot === undefined ? '' : ', screenshot'}${c.page === undefined ? '' : ', text'}`,
    );
    const exchanges =
      recorder === undefined ? (log.skip('record-web-archive', 'off'), undefined) : await log.run('record-web-archive', () => recorder.finish(), (x) => `${x.length} answers`);
    // Network facts are a bonus: if reading them fails, the capture stays.
    const network =
      watcher === undefined
        ? (log.skip('network-facts', 'off'), undefined)
        : await log.run('network-facts', () => watcher.finish(options.now?.() ?? new Date(), undefined, options.viaProxy === true), (n) => (n === undefined ? 'none' : `${n.hops.length} steps${n.tls === undefined ? '' : `, ${n.tls.protocol}`}`)).catch(() => undefined);
    return {
      ...(network === undefined ? {} : { network }),
      ...(mainHeaders === undefined ? {} : { mainHeaders }),
      capture,
      blockedRequests: stats.blockedRequests,
      hiddenElements,
      ...(exchanges === undefined ? {} : { exchanges, skippedAnswers: recorder?.skipped ?? 0 }),
    };
  } finally {
    await context.close().catch(() => undefined);
  }
}
