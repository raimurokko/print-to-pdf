/**
 * What: Tests for the device key and for unencrypted cases with a signing
 *   key: making and unlocking the key, signed lines, the device register,
 *   revocation, and the checks before writing into a case.
 * Why: Lines must show on which device they were written, register lines
 *   must come from key holders only, and a revoked device's later work must
 *   not count; a roll-back of a signed case must be refused.
 * Security/quality: Each refusal is tested; tampering with a signature,
 *   a statement or the pin shows up. Signing takes about 2.5 s per line
 *   (SLH-DSA-128s), so the number of signed lines is kept small.
 */
import { OWN_CONFIG_DIR } from './support/ownhome.ts';
import assert from 'node:assert/strict';
import { readdir, readFile, rm, writeFile, mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { caseDevice, checkCase, guardPlainCase, initCase, removeOrNote, signPlainCase } from '../src/case.ts';
import { createDevice, DeviceError, deviceFingerprint, readDeviceRecord, setActiveDevice, unlockDevice, type DeviceKey } from '../src/device.ts';
import { PlainSignError } from '../src/plainsign.ts';
import { caseReportInput } from '../src/casereport.ts';
import { readPin } from '../src/casesign.ts';
import { checkCustodyStamps } from '../src/check.ts';
import { withLineSignature } from '../src/device.ts';
import { custodyStampFolder, nextCustodyLine } from '@print-to-pdf/core';

let root = '';
let env: NodeJS.ProcessEnv = {};
let key: DeviceKey;
const PASS = 'geraete-passwort-123';
const SIGN = 'signatur-passwort-456';

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-device-'));
  env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg') };
  process.env['PRINT_TO_PDF_CONFIG_DIR'] = env['PRINT_TO_PDF_CONFIG_DIR'];
  await createDevice(PASS, env);
  key = await unlockDevice(PASS, env);
});
after(async () => {
  setActiveDevice(undefined);
  process.env['PRINT_TO_PDF_CONFIG_DIR'] = OWN_CONFIG_DIR;
  if (root !== '') await rm(root, { recursive: true, force: true });
});

describe('device key', () => {
  it('is made once, needs a long passphrase and opens only with it', async () => {
    await assert.rejects(createDevice(PASS, env), (e: unknown) => e instanceof DeviceError && e.reason === 'exists');
    await assert.rejects(createDevice('short', { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg2') }), (e: unknown) => e instanceof DeviceError && e.reason === 'weak-passphrase');
    await assert.rejects(unlockDevice('wrong-passphrase-xyz', env), (e: unknown) => e instanceof DeviceError && e.reason === 'wrong-passphrase');
    const record = await readDeviceRecord(env);
    assert.equal(record?.deviceId, key.record.deviceId);
    assert.match(deviceFingerprint(key.record), /^ptp-dfp1-([a-z2-7]{4}-){7}[a-z2-7]{4}$/u);
  });

  it('refuses a secret file of another device', async () => {
    const other = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg3') };
    await createDevice(PASS, other);
    // Put the other device's secret under this device's record.
    const mixed = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg4') };
    await createDevice(PASS, mixed);
    await writeFile(join(root, 'cfg4', 'device', 'secret.age'), await readFile(join(root, 'cfg3', 'device', 'secret.age')));
    await assert.rejects(unlockDevice(PASS, mixed), (e: unknown) => e instanceof DeviceError && e.reason === 'damaged');
  });
});

describe('signed unencrypted case with a device register', () => {
  const dir = () => join(root, 'akte');

  it('signs lines, registers the device deliberately and checks it all', async () => {
    setActiveDevice(key);
    const made = await initCase(dir(), { title: 'Test', signingPassphrase: SIGN });
    assert.match(made.fingerprint ?? '', /^ptp-fp1-/u);
    // The pin of the plain case never takes the place of an encrypted
    // copy's pin (same case identifier, other key).
    assert.equal((await readPin(made.caseId, [], env)).pin, undefined);
    assert.equal((await readPin(`plain:${made.caseId}`, [], env)).pin?.fingerprint, made.fingerprint);
    const fp = deviceFingerprint(key.record);
    await assert.rejects(caseDevice(dir(), 'add', { passphrase: SIGN, record: key.record, confirm: 'ptp-dfp1-aaaa' }), /ptp-dfp1-/u);
    await assert.rejects(caseDevice(dir(), 'add', { passphrase: 'wrong-passphrase-xyz', record: key.record, confirm: fp }), (e: unknown) => e instanceof PlainSignError && e.reason === 'wrong-passphrase');
    const added = await caseDevice(dir(), 'add', { passphrase: SIGN, record: key.record, confirm: fp.toUpperCase().replace(/-/gu, ' '), person: 'Kim', label: 'Laptop A' });
    assert.equal(added.event.action, 'device-added');
    assert.equal(typeof added.event.nonce, 'string');
    assert.equal(added.event.device, key.record.deviceId);
    await removeOrNote(dir(), 'note', { note: 'eins' });
    const check = await checkCase(dir(), undefined, made.fingerprint);
    assert.equal(check.ok, true, JSON.stringify(check));
    assert.equal(check.devices?.registered, 1);
    assert.equal(check.devices?.signedLines, 3);
    assert.equal(check.signatures?.signedUpTo, 2);
    assert.equal(check.signatures?.unsignedAfter, 1);
    assert.ok((await readdir(join(dir(), 'case-log-signatures'))).includes('2.dsig'));
    const wrongFp = await checkCase(dir(), undefined, 'ptp-fp1-aaaa-bbbb-cccc-dddd-eeee-ffff-gggg-hhhh');
    assert.equal(wrongFp.ok, false);
    assert.ok(wrongFp.fingerprintMismatch !== undefined);
    const signed = await signPlainCase(dir(), SIGN);
    assert.equal(signed.seq, 3);
    assert.equal(signed.created, false);
    assert.equal((await checkCase(dir())).signatures?.unsignedAfter, 0);
  });

  it('finds a changed device signature and a changed statement', async () => {
    const sigFile = join(dir(), 'case-log-signatures', '3.dsig');
    const good = await readFile(sigFile, 'utf8');
    const parsed = JSON.parse(good) as { lineSha256: string };
    // Every manipulation is undone in "finally", so a failing assertion here
    // never leaves the case broken for the tests that follow.
    await writeFile(sigFile, JSON.stringify({ ...parsed, lineSha256: 'a'.repeat(64) }));
    try {
      const bad = await checkCase(dir());
      assert.equal(bad.ok, false);
      assert.match(bad.devices?.problems.join(' ') ?? '', /event 3: device signature not valid/u);
      // The report names the finding on its cover; only rows whose device
      // signature counts say "signed by", the broken one merely names it.
      const report = await caseReportInput(dir(), { locale: 'de' });
      assert.equal(report.check.ok, false);
      assert.ok(report.check.problems.some((p) => p.startsWith('Gerätesignatur zählt nicht:') && p.includes('event 3')), JSON.stringify(report.check.problems));
      const row3 = report.events.find((e) => e.seq === 3);
      assert.equal(row3?.signedBy, undefined);
      assert.ok(row3?.namesDevice?.includes('Laptop A') === true);
      assert.ok(report.events.find((e) => e.seq === 2)?.signedBy?.includes('Laptop A') === true);
    } finally {
      await writeFile(sigFile, good);
    }
    // A missing signature file is treated the same way.
    await rm(sigFile);
    try {
      const report = await caseReportInput(dir(), { locale: 'en' });
      assert.equal(report.events.find((e) => e.seq === 3)?.signedBy, undefined);
    } finally {
      await writeFile(sigFile, good);
    }
    const stFile = join(dir(), 'signatures', '2.json');
    const st = await readFile(stFile, 'utf8');
    await writeFile(stFile, st.replace('"seq":2', '"seq":3'));
    try {
      const changed = await checkCase(dir());
      assert.equal(changed.ok, false);
      // The changed file is ignored like a leftover, so the register line
      // has no statement any more.
      assert.equal(changed.signatures?.leftovers, 1);
      assert.match(changed.signatures?.problems.join(' ') ?? '', /line 2: a key-holder line without its signature/u);
      assert.ok((await caseReportInput(dir(), { locale: 'en' })).check.problems.some((p) => p.startsWith('signature of the case: line 2')));
    } finally {
      await writeFile(stFile, st);
    }
    assert.equal((await checkCase(dir())).ok, true);
  });

  it('refuses a rolled-back case before writing, and a revoked device afterwards', async () => {
    assert.deepEqual(await guardPlainCase(dir(), { env }), {});
    // Cut the last line (and its statement): the pin no longer fits.
    const logFile = join(dir(), 'case-log.jsonl');
    const log = await readFile(logFile, 'utf8');
    const lines = log.split('\n').filter((l) => l !== '');
    await writeFile(logFile, `${lines.slice(0, -1).join('\n')}\n`);
    await rm(join(dir(), 'signatures', '3.json'));
    await assert.rejects(guardPlainCase(dir(), { env }), /rolled back/u);
    await writeFile(logFile, log);
    await signPlainCase(dir(), SIGN);
    const revoked = await caseDevice(dir(), 'revoke', { passphrase: SIGN, deviceId: key.record.deviceId, reason: 'lost' });
    assert.equal(revoked.event.action, 'device-revoked');
    await assert.rejects(removeOrNote(dir(), 'note', { note: 'zwei' }), /revoked/u);
    await assert.rejects(guardPlainCase(dir(), { env }), /revoked/u);
    // Lines before the revocation line count by their place in the log.
    const check = await checkCase(dir());
    assert.equal(check.ok, true, JSON.stringify(check.devices));
    assert.equal(check.devices?.revoked, 1);
    setActiveDevice(undefined);
  });

  it('does not let a removed key, a forged register line or a leftover get through', async () => {
    setActiveDevice(undefined);
    const d = join(root, 'akte2');
    const made = await initCase(d, { signingPassphrase: SIGN });
    await guardPlainCase(d, { env });
    // Taking the key out of case.json does not switch the checks off.
    const caseFile = join(d, 'case.json');
    const json = await readFile(caseFile, 'utf8');
    const { signing: _drop, ...rest } = JSON.parse(json) as Record<string, unknown>;
    await writeFile(caseFile, JSON.stringify(rest));
    await assert.rejects(guardPlainCase(d, { env }), /knows the case as signed/u);
    await assert.rejects(guardPlainCase(d, { env, expectedFingerprint: made.fingerprint ?? '' }), /no signing key/u);
    await writeFile(caseFile, JSON.stringify({ ...rest, signing: { alg: 'other', publicKey: 'x' } }));
    await assert.rejects(guardPlainCase(d, { env }), /wrong form/u);
    await writeFile(caseFile, json);
    // A leftover statement and signature of a stopped run block nothing.
    await writeFile(join(d, 'signatures', '2.json'), '{"statement":{},"signature":"","signed":""}');
    await removeOrNote(d, 'note', { note: 'nach Abbruch' });
    const after = await checkCase(d);
    assert.equal(after.ok, true, JSON.stringify(after.signatures));
    await signPlainCase(d, SIGN);
    assert.equal((await checkCase(d)).signatures?.unsignedAfter, 0);
    // A register line someone wrote without the key is not blessed by a
    // later "case sign", and key holders are stopped before signing.
    const { nextCaseLine } = await import('@print-to-pdf/core');
    const log = (await readFile(join(d, 'case-log.jsonl'), 'utf8')).split('\n').filter((l) => l !== '');
    const forged = await nextCaseLine(log[log.length - 1], [], { action: 'device-added', caseId: made.caseId, at: '2026-12-15T12:00:00+01:00', registeredDevice: { deviceId: '5e2d1c0b-9a8f-4e7d-8c6b-5a4f3e2d1c0b', alg: 'slh-dsa-sha2-128s', publicKey: `${'C'.repeat(42)}A=`, kinds: ['capture'] }, nonce: 'e'.repeat(32) });
    await writeFile(join(d, 'case-log.jsonl'), `${[...log, forged.line].join('\n')}\n`);
    assert.match((await checkCase(d)).signatures?.problems.join(' ') ?? '', /key-holder line without its signature/u);
    await assert.rejects(signPlainCase(d, SIGN), /key-holder line without its signature/u);
    await assert.rejects(caseDevice(d, 'add', { passphrase: SIGN, record: key.record, confirm: deviceFingerprint(key.record) }), /key-holder line without its signature/u);
  });

  it('says that a case without a signing key cannot confirm register lines', async () => {
    const plain = join(root, 'ohne');
    await initCase(plain, {});
    await assert.rejects(caseDevice(plain, 'add', { passphrase: SIGN, record: key.record, confirm: deviceFingerprint(key.record) }), (e: unknown) => e instanceof PlainSignError && e.reason === 'no-key');
  });
});

describe('signed chain of custody', () => {
  it('checks each signed line and refuses a missing signature', async () => {
    setActiveDevice(key);
    const side = join(root, 'side');
    const id = 'p1__ptp';
    const lines: string[] = [];
    for (const action of ['captured', 'validated'] as const) {
      const line = await nextCustodyLine(lines[lines.length - 1], { at: '2026-12-15T10:00:00+01:00', captureId: '0f8e6a2c-1b3d-4e5f-8a9b-0c1d2e3f4a5b', action, manifestSha256: 'a'.repeat(64), device: key.record.deviceId });
      await withLineSignature(join(side, custodyStampFolder(id)), lines.length + 1, line, async () => undefined);
      lines.push(line);
    }
    setActiveDevice(undefined);
    const base = { status: 'valid' as const, events: 2, stamped: 0 };
    const good = await checkCustodyStamps(side, id, lines.join('\n'), base, undefined, undefined);
    assert.equal(good.status, 'valid');
    assert.equal(good.signedLines?.length, 2);
    await rm(join(side, custodyStampFolder(id), '2.dsig'));
    const bad = await checkCustodyStamps(side, id, lines.join('\n'), base, undefined, undefined);
    assert.equal(bad.status, 'invalid');
    assert.match(bad.problem ?? '', /event 2: device signature missing/u);
  });
});
