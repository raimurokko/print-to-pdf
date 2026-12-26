/**
 * What: Tests for the command line's TDM check: fetching the two
 *   well-known files, following redirects, limits, the per-run cache, the
 *   switch "--no-tdm-check" and the crawler list.
 * Why: These are the only requests besides the printed page that go to its
 *   server; they must stay on that server, stay small and never break a
 *   capture.
 * Security/quality: Uses a fake fetch function, so no network is needed;
 *   checks that redirects to other servers are not followed, that no
 *   cookies are asked for and that the browser's user-agent text is sent.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { AI_CRAWLER_FINGERPRINTS, AI_CRAWLERS, checkTdm, fetchWellKnown, isAiCrawler, type Fetcher, type TdmCache } from '../src/tdm.ts';

const UA = 'Mozilla/5.0 test';
const AT = '2026-12-13T10:00:00+01:00';

/** Fake server: answers by address; records every request. */
function fakeServer(routes: Record<string, { status: number; body?: string; location?: string }>): { fetcher: Fetcher; calls: Array<{ url: string; init: RequestInit }> } {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const fetcher: Fetcher = async (url, init) => {
    calls.push({ url, init });
    const route = routes[url];
    if (route === undefined) return new Response('not found', { status: 404 });
    return new Response(route.body ?? '', { status: route.status, headers: route.location === undefined ? {} : { location: route.location } });
  };
  return { fetcher, calls };
}

describe('fetching well-known files', () => {
  it('sends the browser user-agent, no credentials, and follows same-server redirects', async () => {
    const { fetcher, calls } = fakeServer({
      'https://example.org/robots.txt': { status: 301, location: 'https://www.example.org/robots.txt' },
      'https://www.example.org/robots.txt': { status: 200, body: 'User-agent: *\nDisallow:' },
    });
    const result = await fetchWellKnown(new URL('https://example.org/robots.txt'), UA, 1000, fetcher);
    assert.deepEqual(result, { kind: 'ok', text: 'User-agent: *\nDisallow:', url: 'https://www.example.org/robots.txt' });
    assert.equal(calls.length, 2);
    assert.equal(calls[0]?.init.redirect, 'manual');
    assert.equal(calls[0]?.init.credentials, 'omit');
    assert.equal((calls[0]?.init.headers as Record<string, string>)['user-agent'], UA);
  });

  it('does not follow a redirect to another server', async () => {
    const { fetcher, calls } = fakeServer({ 'https://example.org/robots.txt': { status: 302, location: 'https://tracker.example.net/robots.txt' } });
    const result = await fetchWellKnown(new URL('https://example.org/robots.txt'), UA, 1000, fetcher);
    assert.equal(result.kind, 'failed');
    assert.equal(calls.length, 1);
  });

  it('reports missing files, errors, loops and cuts long answers', async () => {
    const { fetcher } = fakeServer({
      'https://example.org/a': { status: 500 },
      'https://example.org/loop': { status: 302, location: '/loop' },
      'https://example.org/big': { status: 200, body: 'x'.repeat(5000) },
    });
    assert.deepEqual(await fetchWellKnown(new URL('https://example.org/none'), UA, 10, fetcher), { kind: 'missing', detail: 'HTTP 404' });
    assert.deepEqual(await fetchWellKnown(new URL('https://example.org/a'), UA, 10, fetcher), { kind: 'failed', detail: 'HTTP 500' });
    assert.deepEqual(await fetchWellKnown(new URL('https://example.org/loop'), UA, 10, fetcher), { kind: 'failed', detail: 'too many redirects' });
    const big = await fetchWellKnown(new URL('https://example.org/big'), UA, 100, fetcher);
    assert.equal(big.kind === 'ok' ? big.text.length : -1, 100);
    const broken: Fetcher = async () => {
      throw new TypeError('fetch failed');
    };
    assert.deepEqual(await fetchWellKnown(new URL('https://example.org/x'), UA, 10, broken), { kind: 'failed', detail: 'no connection' });
  });
});

describe('TDM check of a capture', () => {
  it('combines file, robots.txt, header and meta, and asks each server once', async () => {
    const { fetcher, calls } = fakeServer({
      'https://example.org/.well-known/tdmrep.json': { status: 200, body: JSON.stringify([{ location: '/news/', 'tdm-reservation': 1, 'tdm-policy': 'https://example.org/policy.json' }]) },
      'https://example.org/robots.txt': { status: 200, body: 'User-agent: GPTBot\nDisallow: /news/\n' },
    });
    const cache: TdmCache = new Map();
    const input = { finalUrl: 'https://example.org/news/a?id=1', headers: { 'content-type': 'text/html' }, metaRead: true, fetchFiles: true, userAgent: UA, checkedAt: AT, cache, fetcher };
    const t = await checkTdm(input);
    assert.equal(t.status, 'reserved');
    assert.deepEqual(t.tdmrep, { reservation: 1, policy: 'https://example.org/policy.json', from: 'tdmrep-file' });
    assert.deepEqual(
      t.findings.map((f) => f.source),
      ['tdmrep-file', 'robots-txt'],
    );
    assert.deepEqual(t.findings[1]?.agents, ['gptbot']);
    assert.deepEqual(
      t.checked.map((c) => `${c.source}:${c.outcome}`),
      ['tdmrep-file:found', 'robots-txt:found', 'http-header:nothing', 'html-meta:nothing'],
    );
    await checkTdm({ ...input, finalUrl: 'https://example.org/other' });
    assert.equal(calls.length, 2, 'second page of the same server uses the cache');
  });

  it('makes no request with --no-tdm-check but still reads header and meta', async () => {
    const { fetcher, calls } = fakeServer({});
    const t = await checkTdm({ finalUrl: 'https://example.org/a', headers: { 'TDM-Reservation': '1' }, meta: { reservation: 0 }, metaRead: true, fetchFiles: false, userAgent: UA, checkedAt: AT, fetcher });
    assert.equal(calls.length, 0);
    // The meta element replaces the header (TDMRep order of precedence).
    assert.equal(t.status, 'not-reserved');
    assert.deepEqual(
      t.checked.filter((c) => c.outcome === 'off').map((c) => c.source),
      ['tdmrep-file', 'robots-txt'],
    );
  });

  it('says "none found" when the server has neither file, and "unknown" when nothing could be read', async () => {
    const { fetcher } = fakeServer({});
    assert.equal((await checkTdm({ finalUrl: 'https://example.org/a', headers: {}, metaRead: true, fetchFiles: true, userAgent: UA, checkedAt: AT, fetcher })).status, 'none-found');
    const t = await checkTdm({ finalUrl: 'file:///x.html', metaRead: false, fetchFiles: true, userAgent: UA, checkedAt: AT, fetcher });
    assert.equal(t.status, 'unknown');
  });
});

describe('crawler list', () => {
  it('knows documented crawlers without case and holds valid fingerprints', () => {
    assert.ok(isAiCrawler('gptbot'));
    assert.ok(isAiCrawler('Google-Extended'));
    assert.ok(!isAiCrawler('Googlebot'));
    assert.equal(new Set(AI_CRAWLERS.map((a) => a.toLowerCase())).size, AI_CRAWLERS.length);
    for (const f of AI_CRAWLER_FINGERPRINTS) assert.match(f, /^[0-9a-f]{64}$/u);
  });
});
