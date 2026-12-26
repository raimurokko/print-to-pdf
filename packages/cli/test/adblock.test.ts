/**
 * What: Tests for the ad filter: rule loading, blocking decisions, cache and
 *   fallback behaviour, cache location.
 * Why: The filter changes what ends up in evidence; it must block adverts,
 *   never the article, and never load script rules.
 * Security/quality: Uses small inline lists and a fake download function, so
 *   the tests need no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { cacheFolder, engineFromLists, FILTER_LISTS, LIST_BASE_URL, loadFilterSet, shouldBlock } from '../src/adblock.ts';

const LIST = [
  '||ads.example^',
  '||tracker.example^$third-party',
  'news.example##.ad-slot',
  '##.banner-ad',
  'news.example##+js(set-constant, foo, true)',
].join('\n');

const engine = engineFromLists([LIST]);
const req = (url: string, type = 'image', isMainNavigation = false) =>
  ({ url, sourceUrl: 'https://news.example/story', type, isMainNavigation });

describe('shouldBlock', () => {
  it('blocks listed ad and tracker requests', () => {
    assert.equal(shouldBlock(engine, req('https://ads.example/banner.png')), true);
    assert.equal(shouldBlock(engine, req('https://tracker.example/pixel.gif')), true);
  });
  it('lets article content through', () => {
    assert.equal(shouldBlock(engine, req('https://news.example/img/photo.jpg')), false);
    assert.equal(shouldBlock(engine, req('https://cdn.news.example/app.js', 'script')), false);
  });
  it('never blocks the main page or data URLs', () => {
    assert.equal(shouldBlock(engine, req('https://ads.example/landing', 'document', true)), false);
    assert.equal(shouldBlock(engine, req('data:image/png;base64,AAAA')), false);
  });
});

describe('element hiding', () => {
  it('returns CSS rules but no script rules', () => {
    const result = engine.getCosmeticsFilters({
      url: 'https://news.example/story', hostname: 'news.example', domain: 'news.example',
      classes: ['ad-slot', 'banner-ad'], getBaseRules: true, getInjectionRules: false, getExtendedRules: false,
    });
    assert.match(result.styles, /\.ad-slot/);
    assert.match(result.styles, /\.banner-ad/);
    assert.deepEqual(result.scripts, []);
  });
});

describe('loadFilterSet', () => {
  const folders: string[] = [];
  after(async () => {
    for (const f of folders) await rm(f, { recursive: true, force: true });
  });
  const temp = async () => {
    const f = await mkdtemp(join(tmpdir(), 'ptp-filters-'));
    folders.push(f);
    return f;
  };
  const okFetch = (calls: string[]) =>
    (async (url: string) => {
      calls.push(url);
      return new Response(LIST, { status: 200 });
    }) as unknown as typeof fetch;
  const failFetch = (async () => {
    throw new Error('offline');
  }) as unknown as typeof fetch;

  it('downloads only from the fixed source and caches the result', async () => {
    const folder = await temp();
    const calls: string[] = [];
    const first = await loadFilterSet({ folder, fetchImpl: okFetch(calls), now: new Date('2026-12-12T10:00:00Z') });
    assert.equal(calls.length, FILTER_LISTS.length);
    assert.ok(calls.every((u) => u.startsWith(LIST_BASE_URL)));
    assert.ok(!calls.some((u) => u.includes('resources')));
    assert.equal(first.stale, false);
    const again = await loadFilterSet({ folder, fetchImpl: okFetch(calls), now: new Date('2026-12-15T10:00:00Z') });
    assert.equal(calls.length, FILTER_LISTS.length, 'second run within a week uses the cache');
    assert.equal(again.fetchedAt, first.fetchedAt);
    assert.equal(shouldBlock(again.engine, req('https://ads.example/x.png')), true);
  });

  it('refreshes after a week and falls back to the old cache when offline', async () => {
    const folder = await temp();
    await loadFilterSet({ folder, fetchImpl: okFetch([]), now: new Date('2026-12-01T10:00:00Z') });
    const calls: string[] = [];
    const refreshed = await loadFilterSet({ folder, fetchImpl: okFetch(calls), now: new Date('2026-12-12T10:00:00Z') });
    assert.equal(calls.length, FILTER_LISTS.length);
    assert.equal(refreshed.stale, false);
    const offline = await loadFilterSet({ folder, fetchImpl: failFetch, now: new Date('2026-12-30T10:00:00Z') });
    assert.equal(offline.stale, true);
  });

  it('fails without cache and without network', async () => {
    await assert.rejects(loadFilterSet({ folder: await temp(), fetchImpl: failFetch }), /offline/);
  });

  it('rejects a failed download (HTTP error)', async () => {
    const notFound = (async () => new Response('nope', { status: 404 })) as unknown as typeof fetch;
    await assert.rejects(loadFilterSet({ folder: await temp(), fetchImpl: notFound }), /HTTP 404/);
  });
});

describe('cacheFolder', () => {
  it('follows each system convention', () => {
    assert.equal(cacheFolder({}, '/h', 'darwin'), join('/h', 'Library', 'Caches', 'print-to-pdf'));
    assert.equal(cacheFolder({ XDG_CACHE_HOME: '/x' }, '/h', 'linux'), join('/x', 'print-to-pdf'));
    assert.equal(cacheFolder({}, '/h', 'linux'), join('/h', '.cache', 'print-to-pdf'));
  });
});
