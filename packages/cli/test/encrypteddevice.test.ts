/**
 * What: Tests for device signatures and key-holder events in encrypted
 *   cases: signatures of the case log survive encrypting and opening,
 *   captures added without a key keep their device signature locked,
 *   hand-over, receipt and the device register are written as signed
 *   key-holder steps, opening and rekeying leave a trace in the case, and
 *   an unsigned line with the new seal reason is refused.
 * Why: An encrypted case must show the same history as a plain one (who
 *   handed it over, which devices may write, who opened it) without
 *   revealing any of it to someone without a key, and nobody without a key
 *   may add such lines.
 * Security/quality: Every check looks at the public bytes (no device
 *   identifier, no signature file in plain sight) and at the opened copy
 *   (full case check). Signing takes about 2.5 seconds per line
 *   (SLH-DSA-128s), so the number of signed lines is kept small. No
 *   network access.
 */
import { OWN_CONFIG_DIR } from './support/ownhome.ts';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { addToCase, checkCase, initCase } from '../src/case.ts';
import { appendToEncryptedCase, checkSeal, CryptError, encryptCase, encryptedCaseDevice, encryptedCaseTransfer, openAndRecord, openCase, rekeyCase, signCase } from '../src/casecrypt.ts';
import { createDevice, deviceFingerprint, setActiveDevice, unlockDevice, type DeviceKey } from '../src/device.ts';
import { run } from '../src/run.ts';
import { readAnyCase } from '../src/caseops.ts';
import { caseReportInput } from '../src/casereport.ts';
import { saveBundle } from '../src/writer.ts';

let root = '';
let key: DeviceKey;
const PASS = 'burst swarm slender curve ability various';
const DEVICE_PASS = 'geraete-passwort-123';
const TITLE = 'Hafen Nord Geheimrecherche';

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-encdev-'));
  // Pins and the device key live in a folder of this test only.
  process.env['PRINT_TO_PDF_CONFIG_DIR'] = join(root, 'cfg');
  await createDevice(DEVICE_PASS, { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg') });
  key = await unlockDevice(DEVICE_PASS, { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg') });
});
after(async () => {
  setActiveDevice(undefined);
  process.env['PRINT_TO_PDF_CONFIG_DIR'] = OWN_CONFIG_DIR;
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** Saves one capture with the real writer (test helper). */
async function capture(out: string, n: number): Promise<string> {
  await mkdir(out, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 13, 9, 0, n));
  const url = `https://secret-source.example/${n}`;
  const c: Capture = {
    pdf: Uint8Array.of(1, 2, n), sha256: '', suggestedName: `p${n}.pdf`, baseName: `Quelle${n}`, url, finalUrl: url,
    title: `Quelle ${n}`, retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, n), notes: [],
    docInfo: buildPdfDocumentInfo({ url, title: `Quelle ${n}`, retrievedAt: date, offsetMinutes: 60 }),
  };
  return (await saveBundle(out, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } })).folder;
}

/** A plain case with one capture, and a loose capture for later (test helper). */
async function plainCase(): Promise<{ dir: string; spare: string }> {
  const base = await mkdtemp(join(root, 'plain-'));
  const dir = join(base, 'case');
  await initCase(dir, { title: TITLE });
  await addToCase(dir, await capture(join(base, 'loose'), 1));
  return { dir, spare: await capture(join(base, 'spare'), 2) };
}

/** Every file below a folder, as relative names (test helper). */
async function names(dir: string): Promise<string[]> {
  return (await readdir(dir, { recursive: true })).map((n) => n.split('\\').join('/')).sort();
}

/** Every byte of every file below a folder (test helper). */
async function allBytes(dir: string): Promise<string> {
  let out = '';
  for (const name of await readdir(dir, { recursive: true })) {
    const full = join(dir, name);
    if ((await stat(full)).isFile()) out += (await readFile(full)).toString('latin1');
  }
  return out;
}

/** The seal lines of an encrypted case (test helper). */
async function sealOf(dir: string): Promise<Array<Record<string, unknown>>> {
  return (await readFile(join(dir, 'seal.jsonl'), 'utf8')).split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as Record<string, unknown>);
}

/** The actions of an opened case's log (test helper). */
async function actionsOf(opened: string): Promise<string[]> {
  // Either layout: the functions write the exchange layout, the command
  // line a case stored in OCFL.
  return (await readAnyCase(opened)).events.map((e) => e.action);
}

describe('device signatures and key-holder events in encrypted cases', () => {
  it('keeps device signatures locked through encrypting, keyless capture and opening', async () => {
    setActiveDevice(key);
    try {
      const { dir, spare } = await plainCase();
      assert.ok((await readdir(join(dir, 'case-log-signatures'))).includes('1.dsig'));
      const locked = join(root, 'locked-dev');
      await encryptCase(dir, locked, { recipients: [], passphrase: PASS });
      const before = await names(locked);
      assert.ok(before.includes('log-signatures.age'), 'the signatures travel in one encrypted file');
      assert.ok(!before.some((n) => n.endsWith('.dsig') || n.includes('case-log-signatures') || /seal-stamps\/device-/u.test(n)), 'no signature file in plain sight');
      // A capture added without any key, by this device: no file beyond the
      // capture's own four, and the device does not show.
      await appendToEncryptedCase(locked, spare, {});
      const added = (await names(locked)).filter((n) => !before.includes(n) && !n.startsWith('log/') && !n.startsWith('items/') && n !== 'log' && n !== 'items');
      assert.deepEqual(added.filter((n) => !/^keys\/(log__3|items__[0-9a-f-]{36})\.age\.json$/u.test(n)), []);
      assert.ok(!(await allBytes(locked)).includes(key.record.deviceId), 'the device identifier stays locked');
      const seal = await checkSeal(locked);
      assert.equal(seal.ok, true, seal.problem);
      assert.equal(seal.signature?.unsignedCaptures, 1);
      // Opening restores every signature; the full case check holds them
      // against their lines.
      const opened = join(root, 'opened-dev');
      await openCase(locked, opened, { passphrase: PASS });
      const sigs = await readdir(join(opened, 'case-log-signatures'));
      for (const n of ['1.dsig', '2.dsig', '3.dsig', `device-${key.record.deviceId}.json`]) assert.ok(sigs.includes(n), n);
      const check = await checkCase(opened);
      assert.equal(check.ok, true, check.problem);
      assert.ok((check.devices?.signedLines ?? 0) >= 3);
      assert.deepEqual(check.devices?.problems, []);
    } finally {
      setActiveDevice(undefined);
    }
  });

  it('writes hand-over, receipt and the device register as signed key-holder steps', async () => {
    const { dir, spare } = await plainCase();
    const locked = join(root, 'locked-events');
    await encryptCase(dir, locked, { recipients: [], passphrase: PASS });
    const keys = { passphrase: PASS };
    const handed = await encryptedCaseTransfer(locked, keys, 'handed-over', { target: 'Kanzlei Nord', location: 'Hamburg' });
    assert.equal(handed.event.action, 'handed-over');
    // A receipt finds the open hand-over in the decrypted log.
    const got = await encryptedCaseTransfer(locked, keys, 'received', {});
    assert.deepEqual(got.event.answers, { seq: handed.event.seq, sha256: handed.event.sha256 });
    await assert.rejects(encryptedCaseTransfer(locked, keys, 'received', {}), (e: unknown) => e instanceof Error && (e as { reason?: string }).reason === 'no-handover');
    // The device register: the fingerprint must be typed back.
    await assert.rejects(encryptedCaseDevice(locked, keys, 'add', { record: key.record, confirm: 'ptp-dfp1-wrong' }), (e: unknown) => (e as { reason?: string }).reason === 'confirm-device');
    const added = await encryptedCaseDevice(locked, keys, 'add', { record: key.record, confirm: deviceFingerprint(key.record), kinds: ['capture'] });
    assert.equal(added.fingerprint, deviceFingerprint(key.record));
    const revoked = await encryptedCaseDevice(locked, keys, 'revoke', { deviceId: key.record.deviceId, reason: 'lost' });
    assert.equal(revoked.event.action, 'device-revoked');
    const seals = await sealOf(locked);
    const last = seals[seals.length - 1] as { action: string; reason?: string; nonce?: string };
    assert.equal(last.action, 'locked');
    assert.equal(last.reason, 'event');
    assert.match(last.nonce ?? '', /^[0-9a-f]{32}$/u);
    const seal = await checkSeal(locked);
    assert.equal(seal.ok, true, seal.problem);
    assert.equal(seal.signature?.seq, seals.length, 'the newest signature covers the key-holder line');
    // Nothing readable leaks: not the recipient of the hand-over, not the place.
    const bytes = await allBytes(locked);
    for (const secret of ['Kanzlei Nord', 'Hamburg', key.record.deviceId]) assert.ok(!bytes.includes(secret), `leaks ${secret}`);
    // A capture added without a key afterwards continues the signed state.
    await appendToEncryptedCase(locked, spare, {});
    assert.equal((await checkSeal(locked)).signature?.unsignedCaptures, 1);
    // Opening records itself first (confirming the capture above), then
    // the opened copy holds every event and passes the full check.
    const opened = join(root, 'opened-events');
    // The device revoked above writes nothing more into the case, not even
    // the trace of an opening; so nothing is opened either.
    setActiveDevice(key);
    try {
      await assert.rejects(openAndRecord(locked, opened, keys, undefined, {}), (e: unknown) => (e as { reason?: string }).reason === 'bad-device');
    } finally {
      setActiveDevice(undefined);
    }
    assert.equal(await stat(opened).then(() => true, () => false), false);
    const r = await openAndRecord(locked, opened, keys, undefined, { location: 'Büro 3' });
    assert.equal(r.notRecorded, undefined);
    assert.deepEqual(r.recorded?.map((e) => e.action), ['opened-read']);
    assert.deepEqual((await actionsOf(opened)).slice(2), ['handed-over', 'received', 'device-added', 'device-revoked', 'added', 'opened-read']);
    const check = await checkCase(opened);
    assert.equal(check.ok, true, check.problem);
    assert.deepEqual(check.signatures?.unconfirmedRegister, [5, 6]);
    // The case report lists the unconfirmed register as a hint on its cover.
    const report = await caseReportInput(opened, { locale: 'de' });
    assert.ok(['#5', '#6'].every((n) => report.check.problems.some((p) => p.startsWith(`${n}: Geräte-Register nicht durch eine Signatur der Akte bestätigt`))), JSON.stringify(report.check.problems));
    assert.equal((await checkSeal(locked)).ok, true);
  });

  it('still opens a case into which a revoked device wrote, and reports it', async () => {
    const { dir } = await plainCase();
    const locked = join(root, 'locked-revoked');
    await encryptCase(dir, locked, { recipients: [], passphrase: PASS });
    const keys = { passphrase: PASS };
    await encryptedCaseDevice(locked, keys, 'add', { record: key.record, confirm: deviceFingerprint(key.record), kinds: ['capture'] });
    await encryptedCaseDevice(locked, keys, 'revoke', { deviceId: key.record.deviceId, reason: 'lost' });
    // A capture device without the case key cannot read the register, so
    // it still adds a signed capture after its revocation.
    setActiveDevice(key);
    try {
      await appendToEncryptedCase(locked, await capture(join(root, 'late'), 9), {});
    } finally {
      setActiveDevice(undefined);
    }
    const opened = join(root, 'opened-revoked');
    const r = await openCase(locked, opened, keys);
    assert.match((r.deviceProblems ?? []).join(' '), /signed by a revoked device/u);
    const check = await checkCase(opened);
    assert.equal(check.ok, false);
    assert.equal(check.missing.length + check.changed.length + check.invalid.length, 0);
    // Encrypting the opened copy again is refused while it has device
    // findings; accepting them does not help either, because the copy
    // holds register lines no signature of its own confirms.
    const again = join(root, 'locked-again');
    await assert.rejects(encryptCase(opened, again, { recipients: [], passphrase: PASS }), (e: unknown) => e instanceof CryptError && e.reason === 'device-findings');
    await assert.rejects(encryptCase(opened, again, { recipients: [], passphrase: PASS, acceptDeviceFindings: true }), (e: unknown) => e instanceof CryptError && e.reason === 'register-unconfirmed');
    // Rekeying the encrypted case works: its signature confirms the
    // register, and the findings are counted in the new seal, so the
    // check without a key shows them, and they travel with the case.
    await signCase(locked, keys);
    const count = check.devices?.problems.length ?? 0;
    assert.ok(count >= 1);
    await rekeyCase(locked, again, keys, { recipients: [], passphrase: PASS });
    assert.equal((await checkSeal(again)).acceptedDeviceFindings, count);
    const reopened = await openCase(again, join(root, 'opened-again'), { passphrase: PASS });
    assert.match((reopened.deviceProblems ?? []).join(' '), /signed by a revoked device/u);
  });

  it('records shares made and combined, and rekeying in both cases', async () => {
    const { dir } = await plainCase();
    const locked = join(root, 'locked-shares');
    const out = join(root, 'paper');
    const made = await encryptCase(dir, locked, { recipients: [], shares: { k: 2, holders: [], plainCount: 2, plainOut: out, variant: 'A' } });
    const shares = await Promise.all((made.plainShares ?? []).map((f) => readFile(f, 'utf8')));
    const opened = join(root, 'opened-shares');
    const r = await openAndRecord(locked, opened, { shares }, undefined, {});
    assert.deepEqual(r.recorded?.map((e) => e.action), ['opened-read', 'shares-combined']);
    assert.deepEqual((await actionsOf(opened)).slice(2), ['shares-created', 'opened-read', 'shares-combined']);
    const log = (await readFile(join(opened, 'case-log.jsonl'), 'utf8')).split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as { shares?: unknown });
    assert.deepEqual(log[2]?.shares, { k: 2, n: 2 });
    // Rekeying: the old case points to the new one, the new one back.
    const fresh = join(root, 'locked-rekeyed');
    const moved = await rekeyCase(locked, fresh, { shares }, { recipients: [], passphrase: PASS });
    assert.equal(moved.oldRecorded, true);
    const oldSeal = await checkSeal(locked);
    assert.equal(oldSeal.ok, true, oldSeal.problem);
    const newOpened = join(root, 'opened-rekeyed');
    await openCase(fresh, newOpened, { passphrase: PASS });
    const newLog = (await readFile(join(newOpened, 'case-log.jsonl'), 'utf8')).split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as { action: string; otherCase?: { caseId: string; root: string } });
    // The old case records the rekeying only after the new case exists, so
    // the new case holds its own "rekeyed" line only.
    assert.deepEqual(newLog.slice(-2).map((e) => e.action), ['shares-combined', 'rekeyed']);
    assert.equal(newLog[newLog.length - 1]?.otherCase?.caseId, made.caseId);
    assert.equal(newLog[newLog.length - 1]?.otherCase?.root, made.root);
    const oldOpened = join(root, 'opened-old');
    await openCase(locked, oldOpened, { shares });
    assert.equal((await actionsOf(oldOpened)).pop(), 'rekeyed');
  });

  it('refuses an unsigned line with the key-holder reason, and works on the command line', async () => {
    const { dir } = await plainCase();
    const locked = join(root, 'locked-forged');
    await encryptCase(dir, locked, { recipients: [], passphrase: PASS });
    const text = await readFile(join(locked, 'seal.jsonl'), 'utf8');
    const lines = text.split('\n').filter((l) => l !== '');
    // Someone without a key adds an "event" line and a "locked" line with
    // the reason "event": the seal chain holds, the signature does not.
    const forged = [...lines];
    const push = (patch: Record<string, unknown>): void => {
      const lastLine = forged[forged.length - 1] as string;
      const last = JSON.parse(lastLine) as Record<string, unknown>;
      const body: Record<string, unknown> = { ...last, ...patch, seq: forged.length + 1, prev: createHash('sha256').update(lastLine).digest('hex') };
      delete body['sha256'];
      for (const k of ['eventSha256', 'files', 'reason', 'nonce']) if (patch[k] === undefined) delete body[k];
      forged.push(JSON.stringify({ ...body, sha256: createHash('sha256').update(JSON.stringify(body)).digest('hex') }));
    };
    const files = (JSON.parse(lines[lines.length - 1] as string) as { files: Record<string, string> }).files;
    push({ action: 'event', eventSha256: 'a'.repeat(64) });
    push({ action: 'locked', reason: 'event', nonce: 'b'.repeat(32), files });
    await writeFile(join(locked, 'seal.jsonl'), `${forged.join('\n')}\n`);
    const seal = await checkSeal(locked);
    assert.equal(seal.ok, false);
    assert.equal(seal.signature?.problem, 'unsigned-line');
    await assert.rejects(encryptedCaseTransfer(locked, { passphrase: PASS }, 'handed-over', { target: 'X' }), (e: unknown) => e instanceof CryptError && e.reason === 'signature');
    await writeFile(join(locked, 'seal.jsonl'), text);
    // On the command line: hand-over and a device registration without a
    // signing passphrase (the case's own key signs), then opening with a place.
    const lines2: string[] = [];
    const io = { out: (t: string) => lines2.push(t), err: (t: string) => lines2.push(t) };
    const env = { CASE_PASS: PASS, PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg') };
    const base = ['--passphrase', 'env:CASE_PASS', '--no-timestamp', '--no-device', '--lang', 'en'];
    assert.equal(await run(['case', 'hand-over', locked, '--to', 'Kanzlei', ...base], env, io), 0, lines2.join('\n'));
    const recordFile = join(root, 'device.json');
    await writeFile(recordFile, `${JSON.stringify(key.record)}\n`);
    assert.equal(await run(['case', 'device', locked, 'add', recordFile, '--confirm', deviceFingerprint(key.record), ...base], env, io), 0, lines2.join('\n'));
    assert.equal(await run(['case', 'open', locked, join(root, 'opened-cli'), '--location', 'Archiv', ...base], env, io), 0, lines2.join('\n'));
    assert.match(lines2.join('\n'), /opening is now in the log/u);
    assert.deepEqual((await actionsOf(join(root, 'opened-cli'))).slice(2), ['handed-over', 'device-added', 'opened-read']);
    // The opened copy cannot confirm its register; the message says what it
    // is and which way remains.
    lines2.length = 0;
    assert.notEqual(await run(['case', 'encrypt', join(root, 'opened-cli'), join(root, 'opened-cli-locked'), ...base], env, io), 0);
    assert.match(lines2.join('\n'), /This is an opened working copy with device register lines.*case rekey/u);
    assert.equal(await run(['case', 'check', locked, '--no-device', '--lang', 'en'], env, io), 0, lines2.join('\n'));
  });
});
