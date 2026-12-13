/**
 * What: Tests for the capture log: step timing, failed and skipped steps,
 *   limits, and the published schema.
 * Why: The log documents the procedure for later review; it must be exact,
 *   must not hide failures and must not carry personal data.
 * Security/quality: A fake clock makes times exact; a failing step must
 *   pass its error on unchanged.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { buildCaptureLog, CAPTURE_LOG_NAME, StepLog } from '../src/capturelog.ts';
import { checkSchema } from './schema-check.ts';

const SCHEMA = JSON.parse(readFileSync(new URL('../../../schema/capture-log-v1.schema.json', import.meta.url), 'utf8')) as Record<string, unknown>;

/** A clock that moves 250 ms each time it is read (test helper). */
function fakeClock(): () => Date {
  let t = Date.parse('2026-12-13T09:00:00Z');
  return () => new Date((t += 250));
}

describe('step log', () => {
  it('records each step with times, duration and a short detail', async () => {
    const log = new StepLog(fakeClock());
    const value = await log.run('load-page', () => Promise.resolve(200), (s) => `HTTP ${s}`);
    assert.equal(value, 200);
    log.skip('ad-filter', 'off');
    log.note('write-record', 'x'.repeat(500) + '\u0007');
    const [load, skip, note] = log.steps;
    assert.equal(load?.result, 'ok');
    assert.equal(load?.durationMs, 250);
    assert.equal(load?.detail, 'HTTP 200');
    assert.match(load?.startedAt ?? '', /^2026-12-13T/u);
    assert.equal(skip?.result, 'skipped');
    assert.equal(note?.detail?.length, 300);
  });

  it('records a failed step and passes the error on', async () => {
    const log = new StepLog(fakeClock());
    await assert.rejects(log.run('load-page', () => Promise.reject(new Error('net::ERR_NAME_NOT_RESOLVED'))), /ERR_NAME/u);
    assert.equal(log.steps[0]?.result, 'failed');
    assert.equal(log.steps[0]?.detail, 'net::ERR_NAME_NOT_RESOLVED');
  });

  it('keeps at most 100 steps', () => {
    const log = new StepLog(fakeClock());
    for (let i = 0; i < 150; i += 1) log.note(`s${i}`);
    assert.equal(log.steps.length, 100);
  });
});

describe('capture log', () => {
  it('fits the published schema and has a fixed file name', async () => {
    const log = new StepLog(fakeClock());
    await log.run('load-page', () => Promise.resolve(1));
    log.skip('network-facts', 'off');
    const record = buildCaptureLog({
      id: '2026-12-13_100000_a__ptp',
      source: 'cli',
      environment: { os: 'Darwin 27.2.0', arch: 'arm64', runtime: 'Node.js v26.0.0', browser: 'HeadlessChrome/150.0' },
      settings: { timeoutSeconds: 60, adBlocking: true, tlp: 'TLP:CLEAR' },
      filterLists: { lists: ['easylist/easylist.txt'], fetchedAt: '2026-12-12T00:00:00+01:00', sha256: 'a'.repeat(64) },
      references: [{ id: 'eu-lotl-anchor', asOf: '2026-04-15', checkedAt: '2026-12-13' }],
      steps: log.steps,
    });
    assert.deepEqual(checkSchema(JSON.parse(JSON.stringify(record)), SCHEMA), []);
    assert.deepEqual(record.followingSteps, ['manifest', 'timestamp']);
    assert.equal(CAPTURE_LOG_NAME, 'capture-log.json');
  });
});
