/**
 * What: Tests for devices in the core: the forms of device records and
 *   signature files, the device register rebuilt from a case log, and the
 *   rule that decides whether a line signed by a revoked device counts.
 * Why: A lost device must be blockable without losing what it did before,
 *   and a hand-made register line must never replace a key or move a
 *   revocation unnoticed.
 * Security/quality: Each rule is tested both ways; lines are checked
 *   against the published schemas.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { checkCaseLog, nextCaseLine, type CaseMember } from '../src/caselog.ts';
import { nextCustodyLine } from '../src/custody.ts';
import { deviceEntryProblem, deviceRecordProblem, deviceRegister, deviceSignatureProblem, deviceSignedText, deviceStanding, type RegisteredDevice } from '../src/device.ts';
import { checkSchema } from './schema-check.ts';

const schema = (name: string) => JSON.parse(readFileSync(new URL(`../../../schema/${name}.schema.json`, import.meta.url), 'utf8')) as Record<string, unknown>;
const CASE = '0b7c2e1a-4d5f-4a6b-8c9d-0e1f2a3b4c5d';
const DEV = '5e2d1c0b-9a8f-4e7d-8c6b-5a4f3e2d1c0b';
const DEV2 = '6f3e2d1c-0b9a-4f8e-9d7c-6b5a4f3e2d1c';
const KEY = `${'A'.repeat(42)}A=`;
const KEY2 = `${'B'.repeat(42)}A=`;
const NONCE = 'f'.repeat(32);
const at = (n: number): string => `2026-12-15T10:${String(n).padStart(2, '0')}:00+01:00`;

/** Builds a case log from inputs (test helper). */
async function logOf(inputs: ReadonlyArray<Omit<Parameters<typeof nextCaseLine>[2], 'at' | 'caseId'>>): Promise<string> {
  const lines: string[] = [];
  let members: CaseMember[] = [];
  for (const [i, input] of inputs.entries()) {
    const next = await nextCaseLine(lines[lines.length - 1], members, { ...input, at: at(i), caseId: CASE });
    lines.push(next.line);
    members = next.members;
  }
  return lines.join('\n');
}

const entry = (deviceId = DEV, publicKey = KEY) => ({ deviceId, alg: 'slh-dsa-sha2-128s' as const, publicKey, kinds: ['capture' as const] });

describe('device forms', () => {
  it('accepts a proper record and refuses extra fields, other methods and bad keys', () => {
    const record = { schema: 'print-to-pdf/device', schemaVersion: 1, deviceId: DEV, alg: 'slh-dsa-sha2-128s', publicKey: KEY };
    assert.equal(deviceRecordProblem(record), undefined);
    assert.deepEqual(checkSchema(record, schema('device-v1')), []);
    assert.equal(deviceRecordProblem({ ...record, extra: 1 }), 'unknown field');
    assert.equal(deviceRecordProblem({ ...record, alg: 'ed25519' }), 'unknown signature method');
    assert.equal(deviceRecordProblem({ ...record, publicKey: 'short' }), 'bad public key');
    assert.equal(deviceRecordProblem({ ...record, deviceId: 'DEV' }), 'bad device identifier');
  });

  it('checks a signature file by form and size', () => {
    const signature = Buffer.alloc(7856, 1).toString('base64');
    const sig = { schema: 'print-to-pdf/device-signature', schemaVersion: 1, deviceId: DEV, alg: 'slh-dsa-sha2-128s', lineSha256: 'a'.repeat(64), signature };
    assert.equal(deviceSignatureProblem(sig), undefined);
    assert.deepEqual(checkSchema(sig, schema('device-signature-v1')), []);
    assert.equal(deviceSignatureProblem({ ...sig, signature: Buffer.alloc(100).toString('base64') }), 'bad signature');
    assert.equal(deviceSignatureProblem({ ...sig, lineSha256: 'A'.repeat(64) }), 'bad line hash');
  });

  it('binds the signed text to device and line hash, and refuses other forms', () => {
    assert.equal(deviceSignedText(DEV, 'b'.repeat(64)), `print-to-pdf/device-signature\n${DEV}\n${'b'.repeat(64)}`);
    assert.throws(() => deviceSignedText(DEV, 'x'));
    assert.throws(() => deviceSignedText('nope', 'b'.repeat(64)));
  });

  it('checks register entries: kinds known and unique, label short', () => {
    assert.equal(deviceEntryProblem(entry()), undefined);
    assert.equal(deviceEntryProblem({ ...entry(), kinds: [] }), 'bad device kinds');
    assert.equal(deviceEntryProblem({ ...entry(), kinds: ['capture', 'capture'] }), 'bad device kinds');
    assert.equal(deviceEntryProblem({ ...entry(), kinds: ['phone'] }), 'bad device kinds');
    assert.equal(deviceEntryProblem({ ...entry(), label: 'x'.repeat(81) }), 'bad device label');
  });
});

describe('device register in the case log', () => {
  it('writes and checks register lines, which must carry a random value', async () => {
    const text = await logOf([
      { action: 'opened' },
      { action: 'device-added', registeredDevice: { ...entry(), label: 'Laptop A' }, target: 'Kim', nonce: NONCE, device: DEV },
      { action: 'note', note: 'x', device: DEV },
      { action: 'device-revoked', revokedDevice: DEV, reason: 'lost', nonce: NONCE },
    ]);
    const check = await checkCaseLog(text, CASE);
    assert.equal(check.ok, true, check.problem);
    for (const line of text.split('\n')) assert.deepEqual(checkSchema(JSON.parse(line), schema('case-event-v1')), []);
    const reg = deviceRegister(check.events).devices.get(DEV);
    assert.equal(reg?.person, 'Kim');
    assert.equal(reg?.label, 'Laptop A');
    assert.equal(reg?.revoked?.reason, 'lost');
    await assert.rejects(logOf([{ action: 'opened' }, { action: 'device-added', registeredDevice: entry() }]), /random value/u);
    await assert.rejects(logOf([{ action: 'opened' }, { action: 'device-revoked', revokedDevice: DEV, nonce: NONCE }]), /reason/u);
    await assert.rejects(logOf([{ action: 'opened' }, { action: 'note', registeredDevice: entry(), nonce: NONCE }]), /cannot carry registeredDevice/u);
  });

  it('refuses a device added twice, a key used twice and revocations of unknown or revoked devices', async () => {
    const twice = await logOf([{ action: 'opened' }, { action: 'device-added', registeredDevice: entry(), nonce: NONCE }, { action: 'device-added', registeredDevice: entry(DEV, KEY2), nonce: NONCE }]);
    assert.match((await checkCaseLog(twice, CASE)).problem ?? '', /already registered/u);
    const sameKey = await logOf([{ action: 'opened' }, { action: 'device-added', registeredDevice: entry(), nonce: NONCE }, { action: 'device-added', registeredDevice: entry(DEV2), nonce: NONCE }]);
    assert.match((await checkCaseLog(sameKey, CASE)).problem ?? '', /another device/u);
    const unknown = await logOf([{ action: 'opened' }, { action: 'device-revoked', revokedDevice: DEV, reason: 'lost', nonce: NONCE }]);
    assert.match((await checkCaseLog(unknown, CASE)).problem ?? '', /not registered/u);
    const again = await logOf([{ action: 'opened' }, { action: 'device-added', registeredDevice: entry(), nonce: NONCE }, { action: 'device-revoked', revokedDevice: DEV, reason: 'lost', nonce: NONCE }, { action: 'device-revoked', revokedDevice: DEV, reason: 'other', nonce: NONCE }]);
    assert.match((await checkCaseLog(again, CASE)).problem ?? '', /already revoked/u);
  });

  it('refuses a line whose device or random value has the wrong form', async () => {
    const text = await logOf([{ action: 'opened' }, { action: 'note', note: 'x', device: DEV }]);
    const lines = text.split('\n');
    const bad = { ...JSON.parse(lines[1] as string), device: 'not-a-device' };
    assert.match((await checkCaseLog([lines[0], JSON.stringify(bad)].join('\n'), CASE)).problem ?? '', /changed|device/u);
    await assert.rejects(logOf([{ action: 'opened' }, { action: 'note', note: 'x', nonce: 'short' }]), /random value/u);
  });
});

describe('device in the chain of custody', () => {
  it('names the device in the line and fits the schema', async () => {
    const line = await nextCustodyLine(undefined, { at: at(1), captureId: DEV2, action: 'captured', manifestSha256: 'a'.repeat(64), device: DEV });
    const parsed = JSON.parse(line) as Record<string, unknown>;
    assert.equal(parsed.device, DEV);
    assert.deepEqual(Object.keys(parsed).slice(-3), ['device', 'prev', 'sha256']);
    assert.deepEqual(checkSchema(parsed, schema('custody-event-v1')), []);
    await assert.rejects(nextCustodyLine(undefined, { at: at(1), captureId: DEV2, action: 'captured', manifestSha256: 'a'.repeat(64), device: 'x' }));
  });
});

describe('standing of a line signed by a device', () => {
  const base: RegisteredDevice = { ...entry(), addedSeq: 2, addedAt: at(2) };
  const revoked: RegisteredDevice = { ...base, revoked: { seq: 5, at: '2026-12-15T12:00:00+01:00', reason: 'lost' } };

  it('counts registered devices and flags unknown ones as a hint', () => {
    assert.equal(deviceStanding(base, undefined), 'registered');
    assert.equal(deviceStanding(undefined, undefined), 'unregistered');
  });

  it('keeps earlier work of a revoked device only with a time-stamp before the revocation', () => {
    assert.equal(deviceStanding(revoked, '2026-12-15T10:59:59Z'), 'before-revocation');
    assert.equal(deviceStanding(revoked, '2026-12-15T11:00:00Z'), 'after-revocation');
    assert.equal(deviceStanding(revoked, undefined), 'unproven');
    assert.equal(deviceStanding(revoked, 'not a time'), 'unproven');
    // The revocation's own time-stamp, where it has one, is the cut-off.
    assert.equal(deviceStanding(revoked, '2026-12-15T10:30:00Z', '2026-12-15T10:00:00Z'), 'after-revocation');
  });
});
