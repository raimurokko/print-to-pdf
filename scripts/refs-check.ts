/**
 * What: Checks the outside data in references.json live and writes the date
 *   of each successful check back ("checkedAt"):
 *   - the EU list of trusted lists: signature with the built-in keys (or via
 *     the Commission's pivot lists), sequence, issue and next-update dates,
 *     and whether it still names the Official Journal notice the keys come
 *     from;
 *   - the Official Journal notice itself: the certificates printed in it
 *     must be exactly the built-in keys;
 *   - every national trusted list: download and signature;
 *   - the veraPDF image: whether a newer version is published;
 *   - the built-in time-stamp authorities and NTS time servers: a real
 *     time-stamp over a fixed test value, a real NTS time query;
 *   - the filter lists: each file reachable;
 *   - the media list: age of its oldest check;
 *   - the AI crawler list: every name (and fingerprint) still in the larger
 *     community list, and how many names that list has besides;
 *   - the TDMRep report: still published at its address.
 * Why: Keys, addresses and lists change. This makes upkeep a routine with
 *   a date instead of a surprise (a release needs a check at most 7 days
 *   old).
 * Security/quality: Only the public sources named in references.json and
 *   in the checked EU list are contacted; the time-stamp request carries the
 *   SHA-256 of a fixed text, nothing personal. Changed values (new keys, new
 *   image version) are reported and never taken over: a changed key needs a
 *   reviewed commit. Only checkedAt (and the informational state of the EU
 *   list) is written; "--dry-run" writes nothing. Exit code 1 if anything
 *   needs attention.
 */
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { FILTER_LISTS, LIST_BASE_URL } from '../packages/cli/src/adblock.ts';
import { syncClock, TIME_SOURCES } from '../packages/cli/src/timesync.ts';
import { DEFAULT_AUTHORITIES, stampBytes } from '../packages/cli/src/timestamp.ts';
import { fetchList, followPivots, LOTL_SIGNER_SHA256, LOTL_URL, readLotl, readNationalList } from '../packages/cli/src/trustedlist.ts';
import { AI_CRAWLER_FINGERPRINTS, AI_CRAWLERS } from '../packages/cli/src/tdm.ts';
import { VERAPDF_IMAGE } from '../packages/cli/src/validate.ts';

const root = fileURLToPath(new URL('..', import.meta.url));
const FILE = join(root, 'references.json');
const OJ_URL = 'https://eur-lex.europa.eu/eli/C/2026/1944/oj';
const DRY_RUN = process.argv.includes('--dry-run');

/** Result of one check. */
interface Outcome {
  readonly ok: boolean;
  readonly lines: string[];
  /** Fields to write into the entry besides checkedAt. */
  readonly update?: Record<string, unknown>;
}

/** Fetches text with a time limit. */
async function getText(url: string): Promise<string> {
  const response = await fetch(url, { signal: AbortSignal.timeout(60_000), headers: { 'user-agent': 'print-to-pdf-refs-check (+https://github.com/raimurokko/print-to-pdf)' } });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.text();
}

/** Today as YYYY-MM-DD (UTC). */
const today = (): string => new Date().toISOString().slice(0, 10);

/**
 * What: Checks the EU list of lists and every national list.
 * Why: The core of the qualified time-stamp check depends on them.
 * Security/quality: Uses the same code as the tool itself.
 */
async function checkLists(): Promise<{ lotl: Outcome; anchorNamed: boolean }> {
  const lines: string[] = [];
  const bytes = await fetchList(LOTL_URL);
  let read;
  try {
    read = readLotl(bytes);
  } catch {
    const walk = await followPivots(bytes, fetchList);
    lines.push(`  ! The built-in keys no longer sign the list; followed pivots ${walk.pivots.join(', ')}. New keys: ${walk.keys.join(', ')} – update the code.`);
    read = readLotl(bytes, {}, walk.keys, walk.pivots);
  }
  const text = new TextDecoder().decode(bytes);
  const anchorNamed = text.includes('eli/C/2026/1944');
  lines.push(`  LOTL ${read.info.sequence}, issued ${read.info.issued}, next update ${read.info.nextUpdate ?? '–'}, signed by ${read.info.signer}`);
  if (!anchorNamed) lines.push('  ! The LOTL no longer names OJ C/2026/1944: a new Official Journal notice exists – update the keys.');
  let failed = 0;
  for (const pointer of read.pointers) {
    try {
      const list = readNationalList(await fetchList(pointer.url), pointer);
      if (list.info.expired) {
        failed += 1;
        lines.push(`  ! ${pointer.territory}: past its next update (${list.info.nextUpdate})`);
      }
    } catch (error) {
      failed += 1;
      lines.push(`  ! ${pointer.territory}: ${(error as Error).message} (${pointer.url})`);
    }
  }
  lines.push(`  National lists: ${read.pointers.length - failed} of ${read.pointers.length} fine`);
  const ok = (read.info.viaPivots ?? []).length === 0 && anchorNamed && !read.info.expired;
  return {
    anchorNamed,
    lotl: {
      ok,
      lines,
      update: {
        value: { sequence: read.info.sequence },
        asOf: read.info.issued.slice(0, 10),
        ...(read.info.nextUpdate === undefined ? {} : { validUntil: read.info.nextUpdate.slice(0, 10) }),
      },
    },
  };
}

/**
 * What: Compares the certificates printed in the Official Journal notice
 *   with the built-in fingerprints.
 * Why: The notice is the legal source of the keys.
 * Security/quality: PEM blocks are taken from the page text; any
 *   difference is reported, never applied.
 */
async function checkAnchor(): Promise<Outcome> {
  const html = await getText(OJ_URL);
  const text = html.replace(/<[^>]+>/gu, ' ').replace(/&nbsp;/gu, ' ');
  const found = new Set<string>();
  for (const match of text.matchAll(/(MII[A-Za-z0-9+/=\s]{500,})/gu)) {
    const b64 = (match[1] as string).replace(/\s+/gu, '');
    const der = Buffer.from(b64.slice(0, b64.length - (b64.length % 4)), 'base64');
    const length = der[1] === 0x82 ? ((der[2] ?? 0) << 8 | (der[3] ?? 0)) + 4 : der.length;
    found.add(createHash('sha256').update(der.subarray(0, length)).digest('hex'));
  }
  const same = found.size === LOTL_SIGNER_SHA256.length && LOTL_SIGNER_SHA256.every((f) => found.has(f));
  return { ok: same, lines: [same ? `  OJ C/2026/1944: ${found.size} certificates, all match` : `  ! OJ C/2026/1944 lists ${found.size} certificates that differ from the built-in keys`] };
}

/** Checks whether a newer veraPDF image than the pinned one is published. */
async function checkVeraPdf(): Promise<Outcome> {
  const data = JSON.parse(await getText('https://hub.docker.com/v2/repositories/verapdf/cli/tags?page_size=25&ordering=last_updated')) as { results?: Array<{ name?: string; digest?: string }> };
  const pinned = VERAPDF_IMAGE.split('@')[1] ?? '';
  const tags = data.results ?? [];
  const versions = tags.map((t) => t.name ?? '').filter((n) => /^v?\d+\.\d+\.\d+$/u.test(n));
  const pinnedTag = tags.find((t) => t.digest === pinned)?.name;
  const newest = versions[0];
  const ok = pinnedTag !== undefined && pinnedTag === newest;
  return { ok, lines: [`  pinned ${pinnedTag ?? 'digest (no tag on the first page)'}, newest ${newest ?? '–'}${ok ? '' : ' – check whether to update'}`] };
}

/** Gets a real time-stamp from each built-in authority. */
async function checkAuthorities(): Promise<Outcome> {
  const lines: string[] = [];
  let ok = true;
  for (const authority of DEFAULT_AUTHORITIES) {
    const result = await stampBytes(new TextEncoder().encode('print-to-pdf refs:check'), [authority]);
    ok &&= result.result !== undefined;
    lines.push(`  ${result.result === undefined ? '!' : ' '} ${authority.name}: ${result.result === undefined ? result.errors.join('; ') : `ok, chain to ${result.result.root}`}`);
  }
  return { ok, lines };
}

/** Asks each built-in NTS source once. */
async function checkTimeSources(): Promise<Outcome> {
  const lines: string[] = [];
  let ok = true;
  for (const [code, source] of Object.entries(TIME_SOURCES)) {
    const result = await syncClock(code);
    ok &&= result.clock.method === 'nts';
    lines.push(`  ${result.clock.method === 'nts' ? ' ' : '!'} ${source.label}: ${result.clock.method} ${result.clock.server ?? ''}${result.clock.method === 'nts' ? '' : ` (${result.problems.join('; ')})`}`);
  }
  return { ok, lines };
}

/** Checks that every filter list file can be fetched. */
async function checkFilterLists(): Promise<Outcome> {
  const missing: string[] = [];
  for (const name of FILTER_LISTS) {
    const response = await fetch(`${LIST_BASE_URL}${name}`, { method: 'HEAD', signal: AbortSignal.timeout(30_000) }).catch(() => undefined);
    if (response?.ok !== true) missing.push(name);
  }
  return { ok: missing.length === 0, lines: [missing.length === 0 ? `  all ${FILTER_LISTS.length} files reachable` : `  ! not reachable: ${missing.join(', ')}`] };
}

/** Reports the age of the media list's oldest check. */
async function checkMediaList(): Promise<Outcome> {
  const media = JSON.parse(await readFile(join(root, 'sites', 'media.json'), 'utf8')) as { sites: Array<{ check?: { date?: string } }> };
  const dates = media.sites.map((s) => s.check?.date ?? '').filter((d) => d !== '').sort();
  const oldest = dates[0] ?? '';
  const age = Math.floor((Date.now() - Date.parse(oldest)) / 86_400_000);
  return { ok: age <= 31, lines: [`  ${dates.length} sources, oldest check ${oldest} (${age} days)${age > 31 ? ' – run npm run sites:check' : ''}`], update: { asOf: dates[dates.length - 1], note: `oldest source check ${oldest}` } };
}

/**
 * What: Compares the built-in AI crawler list with the community list.
 * Why: Crawlers are renamed or retired; a name that vanished upstream needs
 *   a look, new names upstream may be worth adding (by a reviewed change).
 * Security/quality: Reads the public JSON file only; nothing is taken over.
 */
async function checkAiCrawlers(): Promise<Outcome> {
  const upstream = Object.keys(JSON.parse(await getText('https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json')) as Record<string, unknown>).map((k) => k.toLowerCase());
  const known = new Set(upstream);
  const gone = AI_CRAWLERS.filter((a) => !known.has(a.toLowerCase()));
  const hashes = new Set(upstream.map((k) => createHash('sha256').update(k).digest('hex')));
  const goneHashes = AI_CRAWLER_FINGERPRINTS.filter((f) => !hashes.has(f)).length;
  const lines = [`  ${AI_CRAWLERS.length} names and ${AI_CRAWLER_FINGERPRINTS.length} fingerprints built in; the community list has ${upstream.length} entries`];
  if (gone.length > 0) lines.push(`  ! no longer listed there: ${gone.join(', ')}`);
  if (goneHashes > 0) lines.push(`  ! ${goneHashes} fingerprint(s) no longer listed there`);
  return { ok: gone.length === 0 && goneHashes === 0, lines };
}

/** Checks that the TDMRep report is still published. */
async function checkTdmrep(): Promise<Outcome> {
  const text = await getText('https://www.w3.org/community/reports/tdmrep/CG-FINAL-tdmrep-20240510/');
  const ok = text.includes('tdm-reservation');
  return { ok, lines: [ok ? '  report reachable' : '  ! report changed (no "tdm-reservation")'] };
}

/**
 * What: Runs all checks, prints a report and updates references.json.
 * Why: One command for the monthly and pre-release routine.
 * Security/quality: A failing check never blocks the others; its entry
 *   keeps the old checkedAt.
 */
async function main(): Promise<void> {
  const data = JSON.parse(await readFile(FILE, 'utf8')) as { references: Array<Record<string, unknown>> };
  const results = new Map<string, Outcome>();
  const attempt = async (id: string, check: () => Promise<Outcome>): Promise<void> => {
    try {
      results.set(id, await check());
    } catch (error) {
      results.set(id, { ok: false, lines: [`  ! ${(error as Error).message}`] });
    }
  };
  try {
    const lists = await checkLists();
    results.set('eu-lotl', lists.lotl);
  } catch (error) {
    results.set('eu-lotl', { ok: false, lines: [`  ! ${(error as Error).message}`] });
  }
  await attempt('eu-lotl-anchor', checkAnchor);
  await attempt('verapdf-image', checkVeraPdf);
  await attempt('tsa-default', checkAuthorities);
  await attempt('time-sources', checkTimeSources);
  await attempt('filter-lists', checkFilterLists);
  await attempt('media-list', checkMediaList);
  await attempt('ai-crawlers', checkAiCrawlers);
  await attempt('tdmrep', checkTdmrep);

  let problems = 0;
  for (const entry of data.references) {
    const id = String(entry['id']);
    const result = results.get(id);
    if (result === undefined) continue;
    console.log(`${result.ok ? 'OK  ' : 'LOOK'} ${id}`);
    for (const line of result.lines) console.log(line);
    if (result.update !== undefined) Object.assign(entry, result.update);
    if (result.ok) entry['checkedAt'] = today();
    else problems += 1;
  }
  if (!DRY_RUN) await writeFile(FILE, `${JSON.stringify(data, null, 2)}\n`);
  console.log(`\n${problems === 0 ? 'All references checked.' : `${problems} reference(s) need attention.`}${DRY_RUN ? ' (dry run, nothing written)' : ` Written: ${FILE}`}`);
  process.exitCode = problems === 0 ? 0 : 1;
}

if (import.meta.main) await main();
