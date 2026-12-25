/**
 * What: Tests for the chain of custody, the technical report, capture
 *   effects and the new identifiers in manifest, log and index.
 * Why: These parts carry the history of a capture; a changed, inserted or
 *   reordered event must be found, and the report must never expose the
 *   collector.
 * Security/quality: Covers each kind of tampering the chain can detect and
 *   states the kind it cannot (truncation) as a known limit.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { buildManifest, indexLine } from '../src/bundle.ts';
import { buildCaptureLog, StepLog } from '../src/capturelog.ts';
import { checkCustody, custodyFileName, nextCustodyLine } from '../src/custody.ts';
import { buildEvidenceRecord, captureEffectsFor } from '../src/evidence.ts';
import { captureReport } from '../src/report.ts';
import { checkSchema } from './schema-check.ts';

const schema = (name: string) => JSON.parse(readFileSync(new URL(`../../../schema/${name}.schema.json`, import.meta.url), 'utf8')) as Record<string, unknown>;
const ID = '0f8e6a2c-1b3d-4e5f-8a9b-0c1d2e3f4a5b';
const M = 'a'.repeat(64);

/** Builds a chain of `n` events (test helper). */
async function chain(n: number): Promise<string[]> {
  const lines: string[] = [];
  for (let i = 0; i < n; i += 1) {
    lines.push(await nextCustodyLine(lines[lines.length - 1], {
      at: `2026-12-13T1${i}:00:00+01:00`,
      captureId: ID,
      action: i === 0 ? 'captured' : 'handed-over',
      ...(i === 0 ? {} : { target: `Recipient ${i}` }),
      manifestSha256: M,
    }));
  }
  return lines;
}

describe('performer role', () => {
  it('is written when given, checks out, fits the schema, and unknown roles are refused', async () => {
    const [first] = await chain(1);
    const line = await nextCustodyLine(first, { at: '2026-12-14T10:00:00+01:00', captureId: ID, action: 'validated', actor: 'Team-A', performerRole: 'examiner', manifestSha256: M });
    const event = JSON.parse(line) as Record<string, unknown>;
    assert.deepEqual(Object.keys(event).slice(6, 8), ['actor', 'performerRole']);
    assert.equal((await checkCustody(`${first}\n${line}\n`)).ok, true);
    assert.deepEqual(checkSchema(event, schema('custody-event-v1')), []);
    await assert.rejects(nextCustodyLine(first, { at: 'x', captureId: ID, action: 'note', performerRole: 'boss' as never, manifestSha256: M }), TypeError);
  });
});

describe('chain of custody', () => {
  it('links each event to the one before and checks out', async () => {
    const lines = await chain(3);
    const result = await checkCustody(`${lines.join('\n')}\n`, { captureId: ID, manifestSha256: M });
    assert.equal(result.ok, true);
    assert.deepEqual(result.events.map((e) => [e.seq, e.action, e.prev === null]), [[1, 'captured', true], [2, 'handed-over', false], [3, 'handed-over', false]]);
    for (const line of lines) assert.deepEqual(checkSchema(JSON.parse(line), schema('custody-event-v1')), []);
    assert.equal(custodyFileName('x__ptp'), 'x__ptp_custody.jsonl');
  });

  it('finds a changed, inserted, removed or reordered event', async () => {
    const lines = await chain(3);
    const changed = [lines[0], (lines[1] as string).replace('Recipient 1', 'Recipient 9'), lines[2]];
    assert.match((await checkCustody(changed.join('\n'))).problem ?? '', /line 2: changed/u);
    const extra = await nextCustodyLine(lines[0], { at: 'x', captureId: ID, action: 'note', manifestSha256: M });
    assert.equal((await checkCustody([lines[0], extra, lines[1], lines[2]].join('\n'))).ok, false);
    assert.match((await checkCustody([lines[0], lines[2]].join('\n'))).problem ?? '', /wrong sequence|link/u);
    assert.equal((await checkCustody([lines[1], lines[0], lines[2]].join('\n'))).ok, false);
  });

  it('refuses a chain that does not start with "captured" or belongs elsewhere', async () => {
    const lines = await chain(2);
    assert.match((await checkCustody(lines.join('\n'), { captureId: '11111111-2222-4333-8444-555555555555' })).problem ?? '', /another capture/u);
    assert.match((await checkCustody(lines.join('\n'), { manifestSha256: 'b'.repeat(64) })).problem ?? '', /another manifest/u);
    const wrongStart = await nextCustodyLine(undefined, { at: '2026-12-13T10:00:00+01:00', captureId: ID, action: 'note', manifestSha256: M });
    assert.match((await checkCustody(wrongStart)).problem ?? '', /must start with "captured"/u);
    assert.equal((await checkCustody('')).ok, false);
  });

  it('cannot see removed last events without per-event time-stamps (known limit)', async () => {
    const lines = await chain(3);
    assert.equal((await checkCustody(lines.slice(0, 2).join('\n'))).ok, true);
  });

  it('cleans free text and refuses bad input', async () => {
    const line = await nextCustodyLine(undefined, { at: 'x', captureId: ID, action: 'captured', actor: 'A\u202eb\u0007', manifestSha256: M });
    assert.equal(JSON.parse(line).actor, 'A b');
    await assert.rejects(nextCustodyLine(undefined, { at: 'x', captureId: ID, action: 'stolen' as never, manifestSha256: M }), /Unknown/u);
    await assert.rejects(nextCustodyLine(undefined, { at: 'x', captureId: ID, action: 'captured', manifestSha256: 'xyz' }), /Bad hash/u);
  });
});

describe('capture history in record, manifest, log, index and report', () => {
  const files = [{ role: 'evidence-pdf' as const, fileName: 'a.pdf', sha256: 'c'.repeat(64), sizeBytes: 3 }, { role: 'wacz' as const, fileName: 'a.wacz', sha256: 'd'.repeat(64), sizeBytes: 3 }];
  const record = buildEvidenceRecord({
    id: '2026-12-13_100000_a__ptp',
    captureId: ID,
    url: 'https://example.org/',
    title: 'A *bold* [link](x) | pipe',
    retrievedAt: new Date('2026-12-13T09:00:00Z'),
    files,
    source: 'cli',
    captureEffects: captureEffectsFor({ source: 'cli', adBlocking: { mode: 'filter-lists', lists: ['x'], listsFetchedAt: 'y', blockedRequests: 4, hiddenElements: true }, scrolled: true, networkRedactions: 2 }),
    collector: { pseudonym: ' Team-A\u0007 ', persona: '' },
  });

  it('marks originals and derived files and lists the changes made', () => {
    assert.deepEqual(record.files.map((f) => [f.role, f.origin]), [['evidence-pdf', 'derived'], ['wacz', 'original']]);
    const effects = record.captureEffects?.map((e) => e.effect);
    assert.deepEqual(effects, ['print-style', 'no-backgrounds', 'header-footer-added', 'pdfa-metadata-added', 'ad-requests-blocked', 'ad-boxes-hidden', 'scrolled-for-lazy-content', 'network-values-redacted']);
    assert.deepEqual(record.collector, { pseudonym: 'Team-A' });
    assert.deepEqual(checkSchema(JSON.parse(JSON.stringify(record)), schema('evidence-v2')), []);
    assert.deepEqual(captureEffectsFor({ source: 'extension', reloadedForArchive: true }).slice(4).map((e) => e.effect), ['user-view', 'reloaded-for-archive']);
  });

  it('puts the capture ID and the sealed hash into the manifest, and the ID into log and index', () => {
    const manifest = buildManifest({
      id: record.id, captureId: ID, createdAt: new Date('2026-12-13T09:00:00Z'), offsetMinutes: 60, tlp: 'TLP:CLEAR',
      files: [{ path: 'a.pdf', sha256: 'c'.repeat(64), sizeBytes: 3, mediaType: 'application/pdf', role: 'evidence-pdf' }],
      privateRecordSha256: 'e'.repeat(64),
    });
    assert.deepEqual(checkSchema(JSON.parse(JSON.stringify(manifest)), schema('manifest-v1')), []);
    assert.throws(() => buildManifest({ id: record.id, createdAt: new Date(), offsetMinutes: 0, tlp: 'TLP:CLEAR', files: [], privateRecordSha256: 'nope' }), /private record/u);
    const steps = new StepLog(() => new Date('2026-12-13T09:00:00Z'));
    steps.note('load-page');
    const log = buildCaptureLog({ id: record.id, captureId: ID, source: 'cli', environment: { os: 'x', arch: 'y', runtime: 'z' }, settings: {}, steps: steps.steps });
    assert.equal(log.collection?.startedAt, log.steps[0]?.startedAt);
    assert.deepEqual(checkSchema(JSON.parse(JSON.stringify(log)), schema('capture-log-v1')), []);
    const line = JSON.parse(indexLine({ id: record.id, captureId: ID, retrievedAt: 'r', url: 'u', title: 't', tlp: 'TLP:CLEAR' }));
    assert.deepEqual(checkSchema(line, schema('index-entry-v1')), []);
  });

  it('writes a readable report without the collector\'s address, in German and English', () => {
    const bundleFiles = [{ path: 'a.pdf', sha256: 'c'.repeat(64), sizeBytes: 3, mediaType: 'application/pdf', role: 'evidence-pdf' as const }];
    const de = captureReport(record, undefined, bundleFiles, 'de', true);
    assert.match(de, /^# Technischer Bericht zur Erfassung/u);
    assert.match(de, /Annex IV/u);
    assert.match(de, /versiegelt in der internen Aufzeichnung/u);
    assert.match(de, /A \\\*bold\\\* \\\[link\\\]\(x\) \\\| pipe/u);
    assert.match(de, /`ad-requests-blocked`/u);
    const en = captureReport(record, undefined, bundleFiles, 'en', false);
    assert.match(en, /not recorded \(protection of the collector\)/u);
  });
});
