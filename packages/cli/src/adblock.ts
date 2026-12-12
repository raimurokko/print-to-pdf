/**
 * What: Blocks advertising and tracking while a page loads in the headless
 *   browser, and hides leftover ad boxes with CSS, using public filter lists
 *   (EasyList, EasyPrivacy, uBlock Origin filters and others).
 * Why: In a PDF, an advert is just another picture; it can only be told
 *   apart from article images before printing. Blocking at load time is the
 *   most reliable way and also keeps trackers from seeing the visit.
 * Security/quality: Only two kinds of rules are used: network rules (a
 *   request is cancelled) and element-hiding rules (CSS "display: none").
 *   Script-injection rules ("scriptlets") and their resource file are never
 *   loaded, so a filter list can never run code inside a page that is being
 *   saved as evidence. The main page itself is never blocked. Lists come from
 *   one fixed address and are refreshed at most once a week.
 */
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { homedir, platform } from 'node:os';
import { join } from 'node:path';
import { FiltersEngine, Request } from '@ghostery/adblocker';
import type { CDPSession, HTTPRequest, Page } from 'puppeteer-core';
import { formatIsoWithOffset } from '@print-to-pdf/core';

/** Fixed source of the filter lists (mirrored by the filter engine's authors). */
export const LIST_BASE_URL = 'https://raw.githubusercontent.com/ghostery/adblocker/master/packages/adblocker/assets/';

/**
 * Lists in use: adverts, trackers, malware hosts and cookie-banner hiding.
 * Cookie-banner rules only hide banners; they never give consent.
 */
export const FILTER_LISTS: readonly string[] = [
  'easylist/easylist.txt',
  'easylist/easyprivacy.txt',
  'easylist/easylist-cookie.txt',
  'peter-lowe/serverlist.txt',
  'ublock-origin/badware.txt',
  'ublock-origin/filters.txt',
  'ublock-origin/filters-2020.txt',
  'ublock-origin/filters-2021.txt',
  'ublock-origin/filters-2022.txt',
  'ublock-origin/filters-2023.txt',
  'ublock-origin/filters-2024.txt',
  'ublock-origin/privacy.txt',
  'ublock-origin/quick-fixes.txt',
  'ublock-origin/resource-abuse.txt',
  'ublock-origin/unbreak.txt',
  'ublock-origin/annoyances-cookies.txt',
];

/** Lists older than this are downloaded again. */
const MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
/** Time limit for downloading one list. */
const FETCH_TIMEOUT_MS = 30_000;

/** A ready filter engine and where its lists came from. */
export interface FilterSet {
  readonly engine: FiltersEngine;
  readonly lists: readonly string[];
  /** When the lists were downloaded, ISO 8601 with offset. */
  readonly fetchedAt: string;
  /** True if the lists are older than a week because a refresh failed. */
  readonly stale: boolean;
}

/** Stored next to the cached engine. */
interface CacheMeta {
  readonly fetchedAt: string;
  readonly lists: readonly string[];
}

/**
 * What: Returns the folder for cached filter data.
 * Why: Follows each system's convention, so the cache can be found and
 *   cleaned with normal tools.
 * Security/quality: Always inside the user's own home or cache folder.
 */
export function cacheFolder(env: NodeJS.ProcessEnv = process.env, home = homedir(), os = platform()): string {
  if (os === 'darwin') return join(home, 'Library', 'Caches', 'print-to-pdf');
  if (os === 'win32') return join(env['LOCALAPPDATA'] ?? join(home, 'AppData', 'Local'), 'print-to-pdf', 'Cache');
  return join(env['XDG_CACHE_HOME'] ?? join(home, '.cache'), 'print-to-pdf');
}

/**
 * What: Builds the filter engine from list texts.
 * Why: One place sets which kinds of rules are accepted.
 * Security/quality: HTML filtering, script injection resources and extended
 *   (scripted) selectors are switched off; only network and CSS-hiding rules
 *   are loaded.
 */
export function engineFromLists(texts: readonly string[]): FiltersEngine {
  return FiltersEngine.parse(texts.join('\n'), {
    loadNetworkFilters: true,
    loadCosmeticFilters: true,
    loadGenericCosmeticsFilters: true,
    loadExtendedSelectors: false,
    enableHtmlFiltering: false,
    loadCSPFilters: false,
  });
}

/**
 * What: Downloads all lists from the fixed source.
 * Why: Needed on first use and once a week.
 * Security/quality: Each download has a time limit and must succeed with
 *   status 200; otherwise the whole refresh fails and the old cache is kept.
 */
async function downloadLists(fetchImpl: typeof fetch): Promise<string[]> {
  return Promise.all(
    FILTER_LISTS.map(async (name) => {
      const response = await fetchImpl(`${LIST_BASE_URL}${name}`, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
      if (!response.ok) throw new Error(`${name}: HTTP ${response.status}`);
      return response.text();
    }),
  );
}

/**
 * What: Writes a file atomically (temporary file, then rename).
 * Why: An interrupted run must not leave a half-written cache behind.
 * Security/quality: The temporary file sits in the same folder.
 */
async function writeAtomic(path: string, data: Uint8Array | string): Promise<void> {
  const temp = `${path}.${process.pid}.tmp`;
  await writeFile(temp, data);
  await rename(temp, path);
}

/**
 * What: Reads the cached engine, if it exists and matches this version.
 * Why: Parsing all lists takes a few seconds; the cache makes runs fast.
 * Security/quality: Any read or format error is treated as "no cache".
 */
async function readCache(folder: string): Promise<{ engine: FiltersEngine; meta: CacheMeta } | undefined> {
  try {
    const meta = JSON.parse(await readFile(join(folder, 'filters-meta.json'), 'utf8')) as CacheMeta;
    if (typeof meta.fetchedAt !== 'string' || !Array.isArray(meta.lists)) return undefined;
    if (meta.lists.join('\n') !== FILTER_LISTS.join('\n')) return undefined;
    const engine = FiltersEngine.deserialize(new Uint8Array(await readFile(join(folder, 'filters-engine.bin'))));
    return { engine, meta };
  } catch {
    return undefined;
  }
}

/**
 * What: Returns a filter engine: from the cache if it is less than a week
 *   old, otherwise freshly downloaded; falls back to an older cache if the
 *   download fails.
 * Why: Keeps network use low and lets the tool work offline after the first
 *   run.
 * Security/quality: Throws only if there is neither a cache nor a working
 *   download; the caller then saves without filtering and says so.
 */
export async function loadFilterSet(options: {
  readonly folder: string;
  readonly now?: Date;
  readonly fetchImpl?: typeof fetch;
}): Promise<FilterSet> {
  const now = options.now ?? new Date();
  const cached = await readCache(options.folder);
  const fresh = cached !== undefined && now.getTime() - Date.parse(cached.meta.fetchedAt) < MAX_AGE_MS;
  if (cached !== undefined && fresh) {
    return { engine: cached.engine, lists: cached.meta.lists, fetchedAt: cached.meta.fetchedAt, stale: false };
  }
  try {
    const engine = engineFromLists(await downloadLists(options.fetchImpl ?? fetch));
    const meta: CacheMeta = { fetchedAt: formatIsoWithOffset(now), lists: FILTER_LISTS };
    await mkdir(options.folder, { recursive: true });
    await writeAtomic(join(options.folder, 'filters-engine.bin'), engine.serialize());
    await writeAtomic(join(options.folder, 'filters-meta.json'), `${JSON.stringify(meta, null, 2)}\n`);
    return { engine, lists: meta.lists, fetchedAt: meta.fetchedAt, stale: false };
  } catch (error) {
    if (cached !== undefined) {
      return { engine: cached.engine, lists: cached.meta.lists, fetchedAt: cached.meta.fetchedAt, stale: true };
    }
    throw error;
  }
}

/** Counts what the blocker did on one page. */
export interface BlockStats {
  blockedRequests: number;
}

/**
 * What: Decides whether one request is blocked.
 * Why: Kept separate from the browser so it can be tested directly.
 * Security/quality: The page's own navigation and data URLs are always
 *   allowed, so a filter rule can never stop the article itself.
 */
export function shouldBlock(
  engine: FiltersEngine,
  request: { readonly url: string; readonly sourceUrl: string; readonly type: string; readonly isMainNavigation: boolean },
): boolean {
  if (request.isMainNavigation || !/^https?:/iu.test(request.url)) return false;
  const details = Request.fromRawDetails({
    url: request.url,
    sourceUrl: request.sourceUrl,
    type: request.type as never,
  });
  return engine.match(details).match;
}

/**
 * What: Turns on request blocking for a page.
 * Why: Must run before the page is loaded, so adverts are never fetched.
 * Security/quality: Every request is answered exactly once (abort or
 *   continue); errors from already-handled requests are ignored.
 */
export async function blockRequests(page: Page, engine: FiltersEngine): Promise<BlockStats> {
  const stats: BlockStats = { blockedRequests: 0 };
  await page.setRequestInterception(true);
  page.on('request', (request: HTTPRequest) => {
    if (request.isInterceptResolutionHandled()) return;
    const frame = request.frame();
    const block = shouldBlock(engine, {
      url: request.url(),
      sourceUrl: frame?.url() || page.url(),
      type: request.resourceType(),
      isMainNavigation: request.isNavigationRequest() && frame === page.mainFrame(),
    });
    if (block) stats.blockedRequests += 1;
    (block ? request.abort('blockedbyclient') : request.continue()).catch(() => undefined);
  });
  return stats;
}

/** Script that lists the class names, ids and link targets on the page. */
const DOM_FEATURES_SCRIPT = `(() => {
  const classes = new Set(), ids = new Set(), hrefs = new Set();
  for (const el of document.querySelectorAll('[class],[id],a[href]')) {
    for (const c of el.classList) classes.add(c);
    if (el.id) ids.add(el.id);
    if (el instanceof HTMLAnchorElement) hrefs.add(el.href);
    if (classes.size > 5000 && ids.size > 5000) break;
  }
  return { classes: [...classes].slice(0, 5000), ids: [...ids].slice(0, 5000), hrefs: [...hrefs].slice(0, 5000) };
})()`;

/**
 * What: Hides elements that match the lists' element-hiding rules.
 * Why: Some adverts come from the site itself and cannot be blocked by
 *   address; their boxes are hidden instead.
 * Security/quality: The stylesheet is added through the browser's own style
 *   interface, not as an element in the page, so the page's content security
 *   policy is not weakened. Only CSS is added; script rules are ignored.
 *   Returns true if any rule applied.
 */
export async function hideAdElements(page: Page, session: CDPSession, engine: FiltersEngine): Promise<boolean> {
  const features = (await page.evaluate(DOM_FEATURES_SCRIPT)) as { classes: string[]; ids: string[]; hrefs: string[] };
  const url = page.url();
  const { hostname, domain } = Request.fromRawDetails({ url });
  const { styles } = engine.getCosmeticsFilters({
    url,
    hostname,
    domain,
    classes: features.classes,
    ids: features.ids,
    hrefs: features.hrefs,
    getBaseRules: true,
    getInjectionRules: false,
    getExtendedRules: false,
    getRulesFromDOM: true,
    getRulesFromHostname: true,
  });
  if (styles.trim() === '') return false;
  await session.send('DOM.enable');
  await session.send('CSS.enable');
  const { frameTree } = await session.send('Page.getFrameTree');
  const { styleSheetId } = await session.send('CSS.createStyleSheet', { frameId: frameTree.frame.id });
  await session.send('CSS.setStyleSheetText', { styleSheetId, text: styles });
  return true;
}
