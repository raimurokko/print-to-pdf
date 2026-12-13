/**
 * What: Checks whether the printed page carried a machine-readable
 *   reservation of text and data mining rights: the TDMRep header fields of
 *   the page's answer, its TDMRep meta elements, the server's
 *   /.well-known/tdmrep.json and its robots.txt rules for AI crawlers.
 * Why: Captures are often summarised by language models later; the record
 *   shows beforehand whether, where and when a reservation was found (the
 *   reading and the summary live in core/tdm.ts).
 * Security/quality: Only the server of the printed page is contacted, for
 *   two small, well-known files, once per run and host, without cookies,
 *   with a 5-second limit and a size limit. Redirects are followed only on
 *   the same host (or its "www." twin), at most three times. The browser's
 *   own user-agent text is sent, so these requests do not stand out from
 *   the capture. "--no-tdm-check" switches the requests off; header and meta
 *   values are still read, as they need no request.
 */
import { createHash } from 'node:crypto';
import { MAX_ROBOTS_BYTES, MAX_TDMREP_BYTES, readTdmrepFile, robotsFinding, summariseTdm, tdmFromHeaders, type TdmCheck, type TdmClaim, type TdmEvidence, type TdmFinding } from '@print-to-pdf/core';

/**
 * Product tokens of crawlers that their operators document as collecting
 * pages for AI training or AI answers. Kept short on purpose: well-known,
 * documented names only. A newer, larger list is compared by
 * "npm run refs:check".
 */
export const AI_CRAWLERS: readonly string[] = [
  'AI2Bot', 'Amazonbot', 'Applebot-Extended', 'Bytespider', 'CCBot', 'ChatGPT-User', 'cohere-ai', 'cohere-training-data-crawler',
  'DeepSeekBot', 'Diffbot', 'DuckAssistBot', 'FacebookBot', 'Google-CloudVertexBot', 'Google-Extended', 'GoogleOther', 'GPTBot',
  'ImagesiftBot', 'meta-externalagent', 'meta-externalfetcher', 'MistralAI-User', 'OAI-SearchBot', 'omgili', 'Perplexity-User',
  'PerplexityBot', 'Timpibot', 'YouBot',
];

/**
 * SHA-256 of further product tokens (lower case) of one AI provider whose
 * name this source tree does not spell out. They are recognised when a
 * robots.txt file names them; the record then shows the name as written
 * in that file.
 */
export const AI_CRAWLER_FINGERPRINTS: readonly string[] = [
  '79dc3b06bcce5bd682b17bfe0ffc59ed4ad319d9c5e633198674266c9adaaf34',
  '1b746b8b0a0c647f36860bd12a6dbd32fd2f812e3a0f176fe353f20e2af2a48d',
  '2095929276053b8cf9ccf080c0a4fd81d86b2259e94e27e7fc1f09de0dee4445',
  '561241e9a2171da4b0f14e674483fa0241b391c9b874db2755b08d846d292b54',
  'f55bfdf4fe881b7e2e6a988392ab13a7a17587119355f5930ceac03818c9f126',
];

const KNOWN = new Set(AI_CRAWLERS.map((a) => a.toLowerCase()));
const FINGERPRINTS = new Set(AI_CRAWLER_FINGERPRINTS);

/**
 * What: Tells whether a robots.txt product token belongs to a known AI
 *   crawler.
 * Why: robotsFinding in core needs the list without knowing how it is kept.
 * Security/quality: Compares lower-case tokens, by name or by fingerprint.
 */
export function isAiCrawler(token: string): boolean {
  const t = token.toLowerCase();
  return KNOWN.has(t) || FINGERPRINTS.has(createHash('sha256').update(t).digest('hex'));
}

/** Time limit per request. */
const TIMEOUT_MS = 5_000;
const MAX_REDIRECTS = 3;

/** Outcome of fetching one well-known file. */
type FetchResult = { readonly kind: 'ok'; readonly text: string; readonly url: string } | { readonly kind: 'missing'; readonly detail: string } | { readonly kind: 'failed'; readonly detail: string };

/** Function that fetches; replaceable in tests. */
export type Fetcher = (url: string, init: RequestInit) => Promise<Response>;

/**
 * What: Tells whether a redirect stays on the printed page's server.
 * Why: The tool may only contact the server of the page it prints.
 * Security/quality: Host names are compared exactly, apart from one
 *   leading "www."; only http and https are allowed.
 */
function sameServer(from: URL, to: URL): boolean {
  const bare = (h: string) => h.toLowerCase().replace(/^www\./u, '');
  return (to.protocol === 'https:' || to.protocol === 'http:') && bare(from.hostname) === bare(to.hostname);
}

/**
 * What: Reads a response body up to a limit.
 * Why: A hostile server could send endless data.
 * Security/quality: Stops reading at the limit and keeps what was read;
 *   decodes as UTF-8 with replacement characters.
 */
async function readLimited(response: Response, limit: number): Promise<string> {
  if (response.body === null) return '';
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (size < limit) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    size += value.byteLength;
  }
  await reader.cancel().catch(() => undefined);
  const all = new Uint8Array(Math.min(size, limit));
  let at = 0;
  for (const chunk of chunks) {
    const part = chunk.subarray(0, Math.min(chunk.byteLength, all.byteLength - at));
    all.set(part, at);
    at += part.byteLength;
  }
  return new TextDecoder().decode(all);
}

/**
 * What: Fetches one small well-known file from the page's server.
 * Why: tdmrep.json and robots.txt live at fixed places on the server.
 * Security/quality: No cookies and no credentials are sent; redirects are
 *   followed by hand and only on the same server; 404 and 410 count as
 *   "missing", every other problem as "failed".
 */
export async function fetchWellKnown(start: URL, userAgent: string, limit: number, fetcher: Fetcher = fetch): Promise<FetchResult> {
  let url = start;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    let response: Response;
    try {
      response = await fetcher(url.href, {
        redirect: 'manual',
        credentials: 'omit',
        headers: { 'user-agent': userAgent, accept: 'application/json, text/plain;q=0.9, */*;q=0.1' },
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch (error) {
      return { kind: 'failed', detail: (error as Error).name === 'TimeoutError' ? 'time limit' : 'no connection' };
    }
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel().catch(() => undefined);
      const location = response.headers.get('location');
      if (location === null) return { kind: 'failed', detail: `HTTP ${response.status} without target` };
      let next: URL;
      try {
        next = new URL(location, url);
      } catch {
        return { kind: 'failed', detail: 'bad redirect' };
      }
      if (!sameServer(start, next)) return { kind: 'failed', detail: 'redirect to another server (not followed)' };
      url = next;
      continue;
    }
    if (response.status === 404 || response.status === 410) {
      await response.body?.cancel().catch(() => undefined);
      return { kind: 'missing', detail: `HTTP ${response.status}` };
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      return { kind: 'failed', detail: `HTTP ${response.status}` };
    }
    try {
      return { kind: 'ok', text: await readLimited(response, limit), url: url.href };
    } catch {
      return { kind: 'failed', detail: 'answer could not be read' };
    }
  }
  return { kind: 'failed', detail: 'too many redirects' };
}

/** What was fetched per server in one run, so each host is asked once. */
export type TdmCache = Map<string, Promise<{ readonly tdmrep: FetchResult; readonly robots: FetchResult }>>;

/**
 * What: Checks all sources for one capture and sums them up.
 * Why: One call for the run; the result goes into the record, the text
 *   version and the report.
 * Security/quality: Never throws. Without "--no-tdm-check" the two files
 *   are fetched once per server and run (cache); with it they are marked
 *   "off". Addresses that are not http(s) are not contacted.
 */
export async function checkTdm(input: {
  readonly finalUrl: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly meta?: TdmClaim;
  /** False if the page was not read (no extractor), so meta is unknown. */
  readonly metaRead: boolean;
  readonly fetchFiles: boolean;
  readonly userAgent: string;
  readonly checkedAt: string;
  readonly cache?: TdmCache;
  readonly fetcher?: Fetcher;
}): Promise<TdmEvidence> {
  const findings: TdmFinding[] = [];
  const checked: TdmCheck[] = [];
  let page: URL | undefined;
  try {
    page = new URL(input.finalUrl);
  } catch {
    page = undefined;
  }
  const web = page !== undefined && (page.protocol === 'https:' || page.protocol === 'http:');

  if (!input.fetchFiles || !web || page === undefined) {
    const outcome = input.fetchFiles ? 'not-available' : 'off';
    checked.push({ source: 'tdmrep-file', outcome }, { source: 'robots-txt', outcome });
  } else {
    const origin = page.origin;
    const cache = input.cache ?? new Map();
    let pending = cache.get(origin);
    if (pending === undefined) {
      pending = Promise.all([
        fetchWellKnown(new URL('/.well-known/tdmrep.json', origin), input.userAgent, MAX_TDMREP_BYTES, input.fetcher),
        fetchWellKnown(new URL('/robots.txt', origin), input.userAgent, MAX_ROBOTS_BYTES, input.fetcher),
      ]).then(([tdmrep, robots]) => ({ tdmrep, robots }));
      cache.set(origin, pending);
    }
    const { tdmrep, robots } = await pending;
    // Both formats compare the path with its query string.
    const path = `${page.pathname}${page.search}`;
    if (tdmrep.kind === 'ok') {
      const read = readTdmrepFile(tdmrep.text, path);
      if (read.error !== undefined) checked.push({ source: 'tdmrep-file', outcome: 'failed', detail: read.error });
      else if (read.claim !== undefined) {
        findings.push({ source: 'tdmrep-file', url: tdmrep.url, reservation: read.claim.reservation, ...(read.claim.policy === undefined ? {} : { policy: read.claim.policy }), ...(read.location === undefined ? {} : { location: read.location }) });
        checked.push({ source: 'tdmrep-file', outcome: 'found' });
      } else checked.push({ source: 'tdmrep-file', outcome: 'nothing', detail: 'no rule for this address' });
    } else checked.push({ source: 'tdmrep-file', outcome: tdmrep.kind, detail: tdmrep.detail });
    if (robots.kind === 'ok') {
      try {
        const found = robotsFinding(robots.text, path, AI_CRAWLERS, isAiCrawler);
        if (found !== undefined) findings.push({ ...found, url: robots.url });
        checked.push({ source: 'robots-txt', outcome: found === undefined ? 'nothing' : 'found' });
      } catch {
        checked.push({ source: 'robots-txt', outcome: 'failed', detail: 'too many rules to check' });
      }
    } else checked.push({ source: 'robots-txt', outcome: robots.kind, detail: robots.detail });
  }

  if (input.headers === undefined) checked.push({ source: 'http-header', outcome: 'not-available' });
  else {
    const claim = tdmFromHeaders(input.headers);
    if (claim !== undefined) findings.push({ source: 'http-header', url: input.finalUrl, ...claim });
    checked.push({ source: 'http-header', outcome: claim === undefined ? 'nothing' : 'found' });
  }

  if (!input.metaRead) checked.push({ source: 'html-meta', outcome: 'not-available' });
  else {
    if (input.meta !== undefined) findings.push({ source: 'html-meta', url: input.finalUrl, ...input.meta });
    checked.push({ source: 'html-meta', outcome: input.meta === undefined ? 'nothing' : 'found' });
  }
  return summariseTdm(findings, checked, input.checkedAt);
}
