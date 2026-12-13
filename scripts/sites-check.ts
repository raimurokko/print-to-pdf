/**
 * What: Checks the public media list (sites/media.json): for each source it
 *   finds a current article through the source's feed, saves it with the
 *   command line into a throw-away folder, measures the result and writes
 *   the outcome and the date back into the list. It also writes the readable
 *   overview docs/media.md.
 * Why: A fixed list with check dates turns "it worked on a few pages" into a
 *   repeatable quality check across regions and languages, and shows where
 *   the tool needs work (consent walls, paywalls, noise, missing dates).
 * Security/quality: Only the listed sites and their feeds are contacted,
 *   one after the other with a pause; nothing is clicked or accepted
 *   (consent walls stay closed and are reported as such). Feeds are
 *   untrusted: size is capped and only http(s) links are used. Article texts
 *   are not kept: the throw-away folder is deleted, only measurements go
 *   into the list. No credentials, no cookies from the user's browser.
 */
import { execFile } from 'node:child_process';
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const root = fileURLToPath(new URL('..', import.meta.url));
const run = promisify(execFile);
const LIST = join(root, 'sites', 'media.json');
const OVERVIEW = join(root, 'docs', 'media.md');
const MAX_FEED_BYTES = 3 * 1024 * 1024;
const PAUSE_MS = 2000;

/** Outcome classes. */
type Status = 'ok' | 'short' | 'consent' | 'paywall' | 'blocked' | 'no-article' | 'no-feed' | 'error';

/** One source in the list. */
interface Site {
  id: string;
  name: string;
  country: string;
  continent: string;
  language: string;
  kind: string;
  homepage: string;
  feed?: string;
  check?: {
    date: string;
    tool: string;
    rules: number;
    status: Status;
    words?: number;
    removedBlocks?: number;
    tables?: number;
    published?: boolean;
    note?: string;
  };
}

/**
 * What: Fetches text with a time and size limit.
 * Why: Feeds and home pages are untrusted and may be huge or slow.
 * Security/quality: Redirects are followed by fetch but stay http(s).
 */
async function fetchText(url: string): Promise<string> {
  const response = await fetch(url, {
    // An honest name instead of the runtime's default: the check does not
    // pretend to be a person's browser.
    headers: { accept: 'application/rss+xml, application/atom+xml, application/xml, text/xml, text/html;q=0.8', 'user-agent': 'print-to-pdf-sites-check (+https://github.com/raimurokko/print-to-pdf)' },
    signal: AbortSignal.timeout(20_000),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const reader = response.body?.getReader();
  if (reader === undefined) return '';
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_FEED_BYTES) {
      await reader.cancel();
      break;
    }
    chunks.push(value);
  }
  return new TextDecoder().decode(Buffer.concat(chunks));
}

/** Decodes the few XML entities that appear in feed links. */
function entities(text: string): string {
  return text.replace(/&amp;/gu, '&').replace(/&#38;/gu, '&').replace(/<!\[CDATA\[(.*?)\]\]>/gsu, '$1').trim();
}

/**
 * What: Reads article links from an RSS or Atom feed, newest first.
 * Why: Feeds always point at current articles, without scraping pages.
 * Security/quality: Only absolute http(s) links are returned.
 */
export function feedLinks(xml: string): string[] {
  const out: string[] = [];
  for (const m of xml.matchAll(/<item[\s>][\s\S]*?<\/item>/giu)) {
    const link = /<link>([\s\S]*?)<\/link>/iu.exec(m[0])?.[1] ?? /<guid[^>]*>(https?:[^<]+)<\/guid>/iu.exec(m[0])?.[1];
    if (link !== undefined) out.push(entities(link));
  }
  for (const m of xml.matchAll(/<entry[\s>][\s\S]*?<\/entry>/giu)) {
    const links = [...m[0].matchAll(/<link\b([^>]*)>/giu)].map((l) => l[1] ?? '');
    const best = links.find((a) => /rel=["']alternate["']/iu.test(a) || !/rel=/iu.test(a));
    const href = best === undefined ? undefined : /href=["']([^"']+)["']/iu.exec(best)?.[1];
    if (href !== undefined) out.push(entities(href));
  }
  return out.filter((u) => /^https?:\/\//iu.test(u));
}

/**
 * What: Reads page addresses from a sitemap, newest first where dates are
 *   given; also returns the sitemaps a sitemap index points to.
 * Why: Sites without a feed almost always publish a sitemap (often a news
 *   sitemap) for search engines.
 * Security/quality: Only http(s) addresses; input is capped by fetchText.
 */
export function sitemapEntries(xml: string): { pages: string[]; maps: string[] } {
  const pick = (tag: string) =>
    [...xml.matchAll(new RegExp(`<${tag}[\\s>][\\s\\S]*?<\\/${tag}>`, 'giu'))].map((m) => {
      const loc = entities(/<loc>([\s\S]*?)<\/loc>/iu.exec(m[0])?.[1] ?? '');
      const date = /<(?:news:publication_date|lastmod)>([^<]+)</iu.exec(m[0])?.[1] ?? '';
      return { loc, date: Date.parse(date) || 0 };
    }).filter((e) => /^https?:\/\//iu.test(e.loc));
  const pages = pick('url').sort((a, b) => b.date - a.date).map((e) => e.loc);
  const maps = pick('sitemap').sort((a, b) => b.date - a.date).map((e) => e.loc);
  return { pages, maps };
}

/** Looks like an article address rather than a section or tag page. */
function articleLike(url: string): boolean {
  const path = new URL(url).pathname;
  return path.split('/').filter(Boolean).length >= 2 || /\d{4,}|[-_][a-z0-9]+[-_][a-z0-9]+[-_]/iu.test(path);
}

/**
 * What: Finds a current article through robots.txt and its sitemaps.
 * Why: Fallback when no feed is found.
 * Security/quality: At most a few requests per site; only the site's own
 *   addresses are followed. robots.txt "Disallow" lines for all agents are
 *   honoured for the chosen article.
 */
async function articleFromSitemap(homepage: string): Promise<string | undefined> {
  const origin = new URL(homepage).origin;
  let robots = '';
  try {
    robots = await fetchText(`${origin}/robots.txt`);
  } catch {
    // no robots.txt: try the usual sitemap names
  }
  const disallowed = disallowedPaths(robots);
  const maps = [...robots.matchAll(/^sitemap:\s*(\S+)/gimu)].map((m) => m[1] ?? '');
  maps.push(`${origin}/sitemap.xml`, `${origin}/sitemap_index.xml`, `${origin}/news-sitemap.xml`);
  // News sitemaps first: they list the newest articles.
  const queue = [...new Set(maps)].sort((a, b) => Number(/news/iu.test(b)) - Number(/news/iu.test(a)));
  for (let fetched = 0; queue.length > 0 && fetched < 6; fetched += 1) {
    const map = queue.shift() ?? '';
    if (!map.startsWith(origin) && new URL(map).hostname.split('.').slice(-2).join('.') !== new URL(origin).hostname.split('.').slice(-2).join('.')) continue;
    let found: { pages: string[]; maps: string[] };
    try {
      found = sitemapEntries(await fetchText(map));
    } catch {
      continue;
    }
    const page = found.pages.find((u) => articleLike(u) && !disallowed.some((d) => new URL(u).pathname.startsWith(d)));
    if (page !== undefined) return page;
    queue.unshift(...found.maps.sort((a, b) => Number(/news/iu.test(b)) - Number(/news/iu.test(a))).slice(0, 3));
  }
  return undefined;
}

/**
 * What: Reads the paths robots.txt forbids for all agents ("User-agent: *").
 * Why: The check is automated, so it keeps to the site's wishes.
 * Security/quality: Simple reading; unknown lines are ignored.
 */
function disallowedPaths(robots: string): string[] {
  const out: string[] = [];
  let forAll = false;
  for (const line of robots.split(/\r?\n/u)) {
    const [key = '', ...rest] = line.split(':');
    const value = rest.join(':').trim();
    if (/^user-agent$/iu.test(key.trim())) forAll = value === '*';
    else if (forAll && /^disallow$/iu.test(key.trim()) && value !== '') out.push(value.replace(/\*.*$/u, ''));
  }
  return out.filter((p) => p !== '');
}

/**
 * What: Finds a feed address announced on a home page.
 * Why: Many sites move their feeds; the page usually names the current one.
 * Security/quality: Only http(s) addresses, resolved against the page.
 */
export function discoverFeed(html: string, base: string): string | undefined {
  for (const m of html.matchAll(/<link\b[^>]*>/giu)) {
    const tag = m[0];
    if (!/rel=["']?alternate/iu.test(tag) || !/type=["']?application\/(rss|atom)\+xml/iu.test(tag)) continue;
    const href = /href=["']([^"']+)["']/iu.exec(tag)?.[1];
    if (href === undefined) continue;
    try {
      const url = new URL(entities(href), base);
      if (url.protocol === 'https:' || url.protocol === 'http:') return url.href;
    } catch {
      // ignore broken addresses
    }
  }
  return undefined;
}

/**
 * What: Picks a current article address for a source.
 * Why: The listed feed first; if it fails, the feed named on the home page.
 * Security/quality: Prefers links on the source's own site.
 */
async function currentArticle(site: Site): Promise<{ url?: string; feed?: string; note?: string }> {
  const candidates: string[] = [];
  if (site.feed !== undefined) candidates.push(site.feed);
  let note = '';
  for (let round = 0; round < 2; round += 1) {
    for (const feed of candidates.splice(0)) {
      try {
        const links = feedLinks(await fetchText(feed));
        const host = new URL(site.homepage).hostname.replace(/^www\d?\./u, '').split('.').slice(-2).join('.');
        const own = links.find((l) => new URL(l).hostname.endsWith(host)) ?? links[0];
        if (own !== undefined) return { url: own, feed };
        note = 'feed without articles';
      } catch (error) {
        note = `feed: ${(error as Error).message}`;
      }
    }
    if (round === 0) {
      try {
        const found = discoverFeed(await fetchText(site.homepage), site.homepage);
        if (found !== undefined && found !== site.feed) candidates.push(found);
      } catch (error) {
        note = `home page: ${(error as Error).message}`;
      }
      // Usual feed addresses, in case the home page names none.
      if (candidates.length === 0) {
        const origin = new URL(site.homepage).origin;
        candidates.push(...['/feed', '/rss', '/rss.xml', '/feed.xml', '/atom.xml', '/index.xml'].map((p) => origin + p).filter((u) => u !== site.feed));
      }
    }
  }
  const fromSitemap = await articleFromSitemap(site.homepage).catch(() => undefined);
  if (fromSitemap !== undefined) return { url: fromSitemap };
  return { note: note || 'no feed or sitemap found' };
}

/**
 * What: Approximate number of words in a text.
 * Why: Scripts without spaces between words (Chinese, Japanese) would
 *   otherwise count as one "word" per sentence; there, about two characters
 *   make one word.
 * Security/quality: Pure helper; a measure, not a linguistic count.
 */
function words(text: string): number {
  const cjk = (text.match(/[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}]/gu) ?? []).length;
  const spaced = text.replace(/[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]/gu, ' ').split(/\s+/u).filter((w) => /\p{L}/u.test(w)).length;
  return spaced + Math.round(cjk / 2);
}

/** Signs of a consent wall or a paywall in the saved text. */
const CONSENT = /(cookie|consent|einwilligung|zustimm|datenschutzeinstellungen|accept all|alle akzeptieren|j'accepte|tout accepter|aceptar|aceitar|privacy settings|manage preferences|we care about your privacy|wir verwenden cookies|ملفات تعريف الارتباط|файлы cookie|файли cookie|隐私政策)/iu;
const PAYWALL = /(abonnieren sie|jetzt abonnieren|abo abschließen|subscribe to (continue|read)|already a subscriber|bereits abonnent|réservé aux abonnés|exclusivo para suscriptores|conteúdo exclusivo|this article is for subscribers|paywall|plus-artikel|\bpur\b)/iu;

/** Addresses of consent pages (a subset of WALL_URL). */
const CONSENT_URL = /(consent|privacy-gate|einwilligung|zustimmung)/iu;

/** Addresses of subscription, sign-in and consent pages. */
const WALL_URL = /\/(suscripci|subscri|abonn|abo\/|abo-|assinatura|assine|paywall|premium|login|signin|anmelden|consent|privacy-gate|einwilligung|zustimmung)/iu;

/**
 * What: Saves one article with the command line and measures the result.
 * Why: Uses exactly the code users run.
 * Security/quality: Throw-away folder, deleted afterwards; only numbers and
 *   the article address are kept.
 */
async function checkArticle(url: string): Promise<NonNullable<Site['check']> extends infer C ? Omit<C & object, 'date' | 'tool' | 'rules'> : never> {
  const dir = await mkdtemp(join(tmpdir(), 'ptp-sites-'));
  try {
    await writeFile(join(dir, 'list.txt'), `${url}\n`);
    const args = [join(root, 'packages/cli/src/main.ts'), '--json', '--lang', 'en', '--out', join(dir, 'out'), '--pdfa-check', 'off', '--no-timestamp', '--no-time-sync', '--no-wacz', '--no-mhtml', '--no-screenshot', '--timeout', '60', join(dir, 'list.txt')];
    let stdout = '';
    try {
      stdout = (await run(process.execPath, args, { cwd: root, maxBuffer: 16 * 1024 * 1024, timeout: 240_000 })).stdout;
    } catch (error) {
      stdout = (error as { stdout?: string }).stdout ?? '';
    }
    const events = stdout.split('\n').filter((l) => l.startsWith('{')).map((l) => JSON.parse(l) as Record<string, unknown>);
    const failed = events.find((e) => e['event'] === 'failed');
    if (failed !== undefined) {
      const reason = String(failed['reason'] ?? '');
      return { status: /\b(401|403|429|451)\b/u.test(reason) ? 'blocked' : 'error', note: reason.slice(0, 120) };
    }
    const saved = events.find((e) => e['event'] === 'saved');
    if (saved === undefined) return { status: 'error', note: 'no result' };
    const folder = String(saved['folder']);
    const botCheck = Array.isArray(saved['notes']) && saved['notes'].includes('bot-check');
    const names = await readdir(folder);
    const recordName = names.find((n) => n.endsWith('.json') && n !== 'manifest.json');
    const record = recordName === undefined ? {} : (JSON.parse(await readFile(join(folder, recordName), 'utf8')) as { finalUrl?: string; page?: { published?: unknown; canonicalUrl?: string } });
    const mdName = names.find((n) => n.endsWith('.md'));
    const md = mdName === undefined ? '' : await readFile(join(folder, mdName), 'utf8');
    const body = md.split('\n---\n').slice(1).join('\n');
    const removed = Number(/blocks removed/u.test(md) ? /, (\d+) blocks removed/u.exec(md)?.[1] : 0);
    const count = words(body);
    const base = { words: count, removedBlocks: removed, tables: (body.match(/^\| ---/gmu) ?? []).length, published: record.page?.published !== undefined };
    // A redirect or canonical link to a subscription or consent page means the
    // text is the offer, not the article, however long it is.
    if (botCheck) return { ...base, status: 'blocked', note: 'bot check page (CAPTCHA) – use the extension' };
    const landed = `${record.finalUrl ?? ''} ${record.page?.canonicalUrl ?? ''}`;
    if (WALL_URL.test(landed) && !WALL_URL.test(url)) {
      return CONSENT_URL.test(landed)
        ? { ...base, status: 'consent', note: 'sent to a consent page – use the extension' }
        : { ...base, status: 'paywall', note: 'sent to a subscription page – use the extension' };
    }
    if (mdName === undefined) return { ...base, status: 'no-article', note: 'no article text recognised' };
    if (count < 150 && CONSENT.test(body)) return { ...base, status: 'consent', note: 'consent wall in the headless browser – use the extension' };
    if (count < 250 && PAYWALL.test(body)) return { ...base, status: 'paywall', note: 'paywall or subscriber teaser' };
    if (count < 120) return { ...base, status: 'short', note: 'very short text – check by hand' };
    return { ...base, status: 'ok' };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** Readable labels for the overview. */
const STATUS_LABEL: Record<Status, string> = {
  ok: '✅ ok',
  short: '⚠️ short text',
  consent: '🔒 consent wall',
  paywall: '💶 paywall',
  blocked: '⛔ blocked',
  'no-article': '⚠️ no article found',
  'no-feed': '❔ no feed or sitemap',
  error: '❌ error',
};

/**
 * What: Writes docs/media.md from the list.
 * Why: People read a table; programs read sites/media.json.
 * Security/quality: Only values from the list; table cells are escaped.
 */
function overview(sites: Site[]): string {
  const cell = (s: string) => s.replace(/\|/gu, '\\|');
  const lines = [
    '# Media list · Medienliste',
    '',
    'Sources checked with print-to-pdf, by continent and country: whether saving works on the command line, and when it was last checked. Made by `npm run sites:check` from [`sites/media.json`](../sites/media.json); do not edit by hand. · Quellen, die mit print-to-pdf geprüft wurden, nach Kontinent und Land: ob das Speichern mit der Kommandozeile klappt und wann zuletzt geprüft wurde. Erzeugt von `npm run sites:check`; bitte nicht von Hand ändern.',
    '',
    'The command line runs without sign-in and without cookies. "consent wall" and "paywall" mean: save these sources with the browser extension. · Die Kommandozeile läuft ohne Anmeldung und ohne Cookies. „consent wall“ und „paywall“ heißen: diese Quellen mit der Browser-Erweiterung speichern.',
    '',
  ];
  const continents = [...new Set(sites.map((s) => s.continent))];
  for (const continent of continents) {
    lines.push(`## ${continent}`, '', '| Country | Source | Kind | Lang | Last check | Result | Words | Removed | Tables | Date found | Note |', '|---|---|---|---|---|---|---|---|---|---|---|');
    for (const s of sites.filter((x) => x.continent === continent)) {
      const c = s.check;
      lines.push(
        `| ${s.country} | [${cell(s.name)}](${s.homepage}) | ${s.kind} | ${s.language} | ${c?.date ?? '–'} | ${c === undefined ? '–' : STATUS_LABEL[c.status]} | ${c?.words ?? '–'} | ${c?.removedBlocks ?? '–'} | ${c?.tables ?? '–'} | ${c?.published === undefined ? '–' : c.published ? 'yes' : 'no'} | ${cell(c?.note ?? '')} |`,
      );
    }
    lines.push('');
  }
  const checked = sites.filter((s) => s.check !== undefined);
  const byStatus = new Map<string, number>();
  for (const s of checked) byStatus.set(s.check?.status ?? '', (byStatus.get(s.check?.status ?? '') ?? 0) + 1);
  lines.push('## Summary · Übersicht', '', `${checked.length} of ${sites.length} sources checked.`, '', ...[...byStatus.entries()].map(([k, v]) => `- ${STATUS_LABEL[k as Status] ?? k}: ${v}`), '');
  return lines.join('\n');
}

/**
 * What: Checks the selected sources and writes list and overview.
 * Why: Kept in a function so the helpers above can be imported by tests
 *   without starting a check run.
 * Security/quality: One source after the other, with a pause.
 */
async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const only = args.includes('--only') ? new Set((args[args.indexOf('--only') + 1] ?? '').split(',')) : undefined;
  const region = args.includes('--country') ? args[args.indexOf('--country') + 1] : undefined;
  const list = JSON.parse(await readFile(LIST, 'utf8')) as { sites: Site[] } & Record<string, unknown>;
  const tool = (JSON.parse(await readFile(join(root, 'package.json'), 'utf8')) as { version: string }).version;
  const rules = Number(/CLEANING_RULES_VERSION = (\d+)/u.exec(await readFile(join(root, 'packages/core/src/mdclean.ts'), 'utf8'))?.[1] ?? 0);
  const today = new Date().toISOString().slice(0, 10);
  if (!args.includes('--overview-only')) {
    for (const site of list.sites) {
      if ((only !== undefined && !only.has(site.id)) || (region !== undefined && site.country !== region)) continue;
      const found = await currentArticle(site);
      if (found.feed !== undefined && found.feed !== site.feed) site.feed = found.feed;
      // The article address is shown here but not kept in the public list:
    // it changes daily and says nothing beyond the date and the feed.
    if (found.url !== undefined) console.log(`   ${found.url}`);
    const result = found.url === undefined ? { status: 'no-feed' as const, note: found.note ?? 'no feed' } : await checkArticle(found.url);
      site.check = { date: today, tool, rules, ...result };
      console.log(`${site.country} ${site.id.padEnd(18)} ${result.status.padEnd(10)} ${'words' in result ? String(result.words ?? '') : ''} ${result.note ?? ''}`);
      await writeFile(LIST, `${JSON.stringify(list, null, 2)}\n`);
      await new Promise((resolve) => setTimeout(resolve, PAUSE_MS));
    }
  }
  await writeFile(OVERVIEW, overview(list.sites));
  console.log(`Wrote sites/media.json and docs/media.md`);
}

if (import.meta.main) await main();
