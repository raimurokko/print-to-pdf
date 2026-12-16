/**
 * What: Tests what "case encrypt" lets through: device findings only on
 *   purpose (and then visible in the seal), never a case whose signing key
 *   was taken out, and only the state that was checked; plus the pin of a
 *   new case going to the configuration given.
 * Why: Inside an encrypted case findings can only be seen with a key; an
 *   encrypted case must never check "OK" without a key while it hides one.
 * Security/quality: Temporary folders and a test configuration folder only;
 *   no network (time-stamps are off).
 */
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { appendFile, cp, mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { buildPdfDocumentInfo, evidenceForCapture, nextCaseLine, type Capture } from '@print-to-pdf/core';
import { addToCase, appendToPlainLog, deviceInput, initCase, readCase } from '../src/case.ts';
import { CryptError, encryptCase } from '../src/casecrypt.ts';
import { checkAnyCase } from '../src/caseops.ts';
import { readPin } from '../src/casesign.ts';
import { createDevice, deviceFingerprint, unlockDevice } from '../src/device.ts';
import { cliMessages } from '../src/messages.ts';
import { initOcflCase, ocflCaseHeads, ocflRemoveOrNote, readOcflCase } from '../src/ocflcase.ts';
import { run } from '../src/run.ts';
import { saveBundle } from '../src/writer.ts';

let root = '';
let env: NodeJS.ProcessEnv = {};
const SP = 'signatur-passwort-456';
const PP = 'burst swarm slender curve ability various';

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-encguard-'));
  env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg'), SP, PP };
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** Runs the command line; exit code, standard output and error text (test helper). */
async function cli(args: string[], extra: NodeJS.ProcessEnv = {}, lang = 'en'): Promise<{ code: number; out: string; text: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await run([...args, '--lang', lang, '--no-timestamp', '--no-device'], { ...env, ...extra }, { out: (t) => out.push(t), err: (t) => err.push(t) });
  return { code, out: out.join('\n'), text: err.join('\n') };
}

/** The "case" event of a JSON output (test helper). */
function caseEvent(out: string): { event: string; ok?: boolean; signature?: { state?: string; problem?: string } } | undefined {
  return out.split('\n').map((l) => JSON.parse(l) as { event: string; ok?: boolean; signature?: { state?: string; problem?: string } }).find((e) => e.event === 'case');
}

/** Whether a path exists (test helper). */
async function exists(path: string): Promise<boolean> {
  return stat(path).then(() => true, () => false);
}

/** Saves one capture with the real writer (test helper). */
async function capture(out: string, n = 1): Promise<string> {
  await mkdir(out, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 16, 9, 0, n));
  const url = `https://example.com/${n}`;
  const c: Capture = {
    pdf: Uint8Array.of(1, 2, 3), sha256: '', suggestedName: 'p.pdf', baseName: 'Seite', url, finalUrl: url,
    title: 'Seite Hafen', retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, 3), notes: [],
    docInfo: buildPdfDocumentInfo({ url, title: 'Seite', retrievedAt: date, offsetMinutes: 60 }),
  };
  return (await saveBundle(out, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } })).folder;
}

/** Adds a line to a case in the folder layout that names a device but carries no signature (test helper). */
async function folderLineWithoutDeviceSignature(dir: string): Promise<void> {
  const state = await readCase(dir);
  const next = await nextCaseLine(state.lines[state.lines.length - 1], state.members, { action: 'note', note: 'from a device', device: randomUUID(), at: new Date().toISOString(), caseId: state.info.caseId });
  await appendFile(join(dir, 'case-log.jsonl'), `${next.line}\n`);
}

/**
 * Adds a "device added" line as anyone with write access could, without
 * any signature: what a key holder's line looks like, nothing more (test
 * helper).
 */
async function forgedRegisterLine(dir: string, record: Awaited<ReturnType<typeof createDevice>>): Promise<void> {
  const state = await readOcflCase(dir);
  const { input } = deviceInput(state.events, 'add', { record, confirm: deviceFingerprint(record) });
  const next = await nextCaseLine(state.lines[state.lines.length - 1], state.members, { ...input, nonce: randomUUID().replace(/-/gu, ''), at: new Date().toISOString(), caseId: state.store.info.caseId });
  await state.store.commitLog(new Map([[`log/${state.lines.length + 1}.jsonl`, new TextEncoder().encode(`${next.line}\n`)]]), new Date());
}

const sha = (text: string): string => createHash('sha256').update(text).digest('hex');

/**
 * Copies an encrypted case and takes its signing key out of case.json,
 * the way anyone with write access could: seal lines changed and the
 * hash chain computed again (no secret needed). Every sign that the case
 * was signed is removed, except the one named in "keep" (test helper).
 */
async function stripSigning(source: string, target: string, keep: 'nothing' | 'statements' | 'key file' | 'device findings' | 'chain stamps' | 'reason', reason = 'event'): Promise<string> {
  await cp(source, target, { recursive: true });
  const out: string[] = [];
  for (const text of (await readFile(join(target, 'seal.jsonl'), 'utf8')).split('\n').filter((l) => l !== '')) {
    const body = JSON.parse(text) as Record<string, unknown>;
    delete body['sha256'];
    if (keep !== 'device findings') delete body['deviceFindings'];
    if (keep !== 'chain stamps') delete body['chainInvalid'];
    if (body['reason'] === 'event') body['reason'] = keep === 'reason' ? reason : 'resealed';
    const files = body['files'] as Record<string, string> | undefined;
    if (keep !== 'key file' && files !== undefined) {
      delete files['casekey/signing.age'];
      delete files['keys/casekey__signing.age.json'];
    }
    body['prev'] = out.length === 0 ? null : sha(out[out.length - 1] as string);
    out.push(JSON.stringify({ ...body, sha256: sha(JSON.stringify(body)) }));
  }
  await writeFile(join(target, 'seal.jsonl'), `${out.join('\n')}\n`);
  if (keep !== 'key file') for (const f of ['casekey/signing.age', 'keys/casekey__signing.age.json']) await rm(join(target, f), { force: true });
  if (keep !== 'statements') await rm(join(target, 'signatures'), { recursive: true, force: true });
  const info = JSON.parse(await readFile(join(target, 'case.json'), 'utf8')) as { encrypted: Record<string, unknown> };
  delete info.encrypted['signing'];
  await writeFile(join(target, 'case.json'), `${JSON.stringify(info, null, 2)}\n`);
  return target;
}

/** Adds a line that names a device but carries no signature (test helper). */
async function lineWithoutDeviceSignature(dir: string): Promise<void> {
  const state = await readOcflCase(dir);
  const next = await nextCaseLine(state.lines[state.lines.length - 1], state.members, { action: 'note', note: 'from a device', device: randomUUID(), at: new Date().toISOString(), caseId: state.store.info.caseId });
  await state.store.commitLog(new Map([[`log/${state.lines.length + 1}.jsonl`, new TextEncoder().encode(`${next.line}\n`)]]), new Date());
}

describe('case encrypt', () => {
  it('refuses a case with device findings, and on purpose writes their number into the seal', async () => {
    const d = join(root, 'devices');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    await lineWithoutDeviceSignature(d);
    assert.ok(((await checkAnyCase(d)).devices?.problems.length ?? 0) > 0);
    const refused = await cli(['case', 'encrypt', d, join(root, 'devices-locked'), '--passphrase', 'env:PP']);
    assert.notEqual(refused.code, 0);
    assert.match(refused.text, /device findings and is therefore not encrypted/u);
    const locked = join(root, 'devices-locked-2');
    const made = await cli(['case', 'encrypt', d, locked, '--passphrase', 'env:PP', '--despite-device-findings']);
    assert.equal(made.code, 0, made.text);
    // Without any key, the check says the case hides device findings.
    const check = await cli(['case', 'check', locked, '--json']);
    assert.match(check.text, /encrypted despite 1 device finding/u);
    const event = check.out.split('\n').map((l) => JSON.parse(l) as { event: string; acceptedDeviceFindings?: number }).find((e) => e.event === 'case');
    assert.equal(event?.acceptedDeviceFindings, 1);
    assert.match(await readFile(join(locked, 'seal.jsonl'), 'utf8'), /"deviceFindings":1/u);
  });

  it('refuses a case whose signing key was taken out of case.json', async () => {
    const d = join(root, 'unsigned-now');
    assert.equal((await cli(['case', 'init', d, '--signing-passphrase', 'env:SP'])).code, 0);
    assert.equal((await cli(['case', 'note', d, '--note', 'a'])).code, 0);
    const file = join(d, 'case.json');
    const info = JSON.parse(await readFile(file, 'utf8')) as Record<string, unknown>;
    delete info['signing'];
    await writeFile(file, `${JSON.stringify(info, null, 2)}\n`);
    const check = await checkAnyCase(d);
    assert.equal(check.ok, false);
    assert.ok(check.signatures?.problems.some((p) => p.includes('was the key removed')), JSON.stringify(check.signatures));
    // On a device that never saw the case (no pin), the check itself must
    // stop it; with the pin, the guard already does.
    const r = await cli(['case', 'encrypt', d, join(root, 'unsigned-now-locked'), '--passphrase', 'env:PP'], { PRINT_TO_PDF_CONFIG_DIR: join(root, 'fresh-cfg') });
    assert.notEqual(r.code, 0);
    assert.match(r.text, /not intact/u);
    const pinned = await cli(['case', 'encrypt', d, join(root, 'unsigned-now-locked-2'), '--passphrase', 'env:PP']);
    assert.notEqual(pinned.code, 0);
  });

  it('refuses a statement planted for an existing unsigned line, and the check reports it', async () => {
    const d = join(root, 'junk-statement');
    assert.equal((await cli(['case', 'init', d, '--signing-passphrase', 'env:SP'])).code, 0);
    assert.equal((await cli(['case', 'note', d, '--note', 'a'])).code, 0);
    await (await readOcflCase(d)).store.commitLog(new Map([['signatures/2.json', new TextEncoder().encode('junk')]]), new Date());
    const check = await checkAnyCase(d);
    assert.equal(check.ok, false);
    assert.deepEqual(check.storage?.orphans, ['case log: signatures/2.json']);
    assert.equal(check.signatures?.leftovers, undefined, 'not counted as a mere leftover');
    const shown = await cli(['case', 'check', d]);
    assert.notEqual(shown.code, 0);
    assert.match(shown.text, /a file that belongs to no line: case log: signatures\/2\.json/u);
    assert.match((await cli(['case', 'check', d], {}, 'de')).text, /Datei, die zu keiner Zeile gehört: Akten-Protokoll: signatures\/2\.json/u);
    // Writing into the case and encrypting it are refused.
    assert.notEqual((await cli(['case', 'note', d, '--note', 'b'])).code, 0);
    const target = join(root, 'junk-statement-locked');
    assert.notEqual((await cli(['case', 'encrypt', d, target, '--passphrase', 'env:PP'], { PRINT_TO_PDF_CONFIG_DIR: join(root, 'junk-cfg') })).code, 0);
    assert.equal(await exists(join(target, 'seal.jsonl')), false);
  });

  it('names a statement without a signing key in German in the German output', async () => {
    const d = join(root, 'unsigned-now-de');
    assert.equal((await cli(['case', 'init', d, '--signing-passphrase', 'env:SP'])).code, 0);
    const file = join(d, 'case.json');
    const info = JSON.parse(await readFile(file, 'utf8')) as Record<string, unknown>;
    delete info['signing'];
    await writeFile(file, `${JSON.stringify(info, null, 2)}\n`);
    const r = await cli(['case', 'check', d], { PRINT_TO_PDF_CONFIG_DIR: join(root, 'unsigned-now-de-cfg') }, 'de');
    assert.match(r.text, /case\.json nennt keinen Signaturschlüssel, aber es gibt 1 Signatur-Erklärung\. Wurde der Schlüssel entfernt\?/u);
    assert.doesNotMatch(r.text, /names no signing key|was the key removed/u);
  });

  it('leaves a leftover statement of the folder layout behind when the case moves into OCFL', async () => {
    const old = join(root, 'leftover-folder');
    await initCase(old, { signingPassphrase: SP, env });
    await appendToPlainLog(old, { action: 'note', note: 'unsigned' });
    await writeFile(join(old, 'signatures', '2.json'), 'left over');
    const before = await checkAnyCase(old);
    assert.equal(before.ok, true, before.problem);
    assert.equal(before.signatures?.leftovers, 1, 'tolerated in the folder layout');
    const moved = join(root, 'leftover-moved');
    const r = await cli(['case', 'migrate', old, moved, '--signing-passphrase', 'env:SP']);
    assert.equal(r.code, 0, r.text);
    const after = await checkAnyCase(moved);
    assert.equal(after.ok, true, JSON.stringify(after.storage));
  });

  it('sees every change of the stored case in its heads', async () => {
    const d = join(root, 'heads');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    assert.equal((await cli(['case', 'add', d, await capture(join(root, 'heads-loose'))])).code, 0);
    const before = await ocflCaseHeads(d);
    assert.equal(await ocflCaseHeads(d), before);
    assert.equal((await cli(['case', 'note', d, '--note', 'b'])).code, 0);
    const afterNote = await ocflCaseHeads(d);
    assert.notEqual(afterNote, before);
    // A new version of a capture's own object, with the log unchanged.
    const state = await readOcflCase(d);
    const m = state.members[0] as NonNullable<(typeof state.members)[0]>;
    await state.store.commitCapture(m.captureId, new Map([['custody/1.late.tsr', Uint8Array.of(0x30)]]), new Date());
    const afterMember = await ocflCaseHeads(d);
    assert.notEqual(afterMember, afterNote, 'a write into a capture object is seen');
    // case.json swapped, everything else unchanged.
    const file = join(d, 'case.json');
    await writeFile(file, (await readFile(file, 'utf8')).replace(/\n$/u, ' \n'));
    assert.notEqual(await ocflCaseHeads(d), afterMember, 'a changed case.json is seen');
  });
});

describe('the help text', () => {
  it('explains --despite-device-findings among the options, in both languages', () => {
    assert.match(cliMessages('de').usage, /\n {2}--despite-device-findings {2}case encrypt: trotz Gerätebefunden verschlüsseln;/u);
    assert.match(cliMessages('en').usage, /\n {2}--despite-device-findings {2}case encrypt: encrypt despite device findings;/u);
  });
});

describe('a new case', () => {
  it('stores its pin in the configuration it was given', async () => {
    const other = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'other-cfg') };
    const made = await initOcflCase(join(root, 'pinned'), { signingPassphrase: SP, env: other });
    assert.equal((await readPin(`plain:${made.caseId}`, [], other)).pin?.fingerprint, made.fingerprint);
  });
});

describe('a case that changes while it is encrypted', () => {
  it('is not encrypted when a line is added between the check and writing it out', async () => {
    const d = join(root, 'changing');
    await initOcflCase(d, { env });
    const target = join(root, 'changing-locked');
    const err: string[] = [];
    const code = await run(['case', 'encrypt', d, target, '--passphrase', 'env:PP', '--lang', 'en', '--no-timestamp', '--no-device'], env, { out: () => undefined, err: (t) => err.push(t) }, {
      pause: async (point) => {
        if (point === 'encrypt-checked') await ocflRemoveOrNote(d, 'note', { note: 'added meanwhile' });
      },
    });
    assert.notEqual(code, 0);
    assert.match(err.join('\n'), /The case changed while it was being checked\. Nothing was encrypted\. Please try again\./u);
    assert.doesNotMatch(err.join('\n'), /signed|signing key/u);
    assert.equal(await readFile(join(target, 'seal.jsonl'), 'utf8').then(() => true, () => false), false, 'nothing was encrypted');
    // The same in German, with no English words in it.
    const errDe: string[] = [];
    const codeDe = await run(['case', 'encrypt', d, join(root, 'changing-locked-de'), '--passphrase', 'env:PP', '--lang', 'de', '--no-timestamp', '--no-device'], env, { out: () => undefined, err: (t) => errDe.push(t) }, {
      pause: async (point) => {
        if (point === 'encrypt-checked') await ocflRemoveOrNote(d, 'note', { note: 'noch eine' });
      },
    });
    assert.notEqual(codeDe, 0);
    assert.match(errDe.join('\n'), /Die Akte wurde während des Prüfens geändert\. Nichts wurde verschlüsselt\. Bitte erneut versuchen\./u);
    assert.doesNotMatch(errDe.join('\n'), /changed|signiert/u);
  });
});

describe('an encrypted case whose signing key was taken out', () => {
  it('fails the check without a key while any sign remains that it was signed', async () => {
    const d = join(root, 'strip');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    await lineWithoutDeviceSignature(d);
    const locked = join(root, 'strip-locked');
    const made = await cli(['case', 'encrypt', d, locked, '--passphrase', 'env:PP', '--despite-device-findings']);
    assert.equal(made.code, 0, made.text);
    // A key holder's step leaves a seal line with the reason "event".
    const handed = await cli(['case', 'hand-over', locked, '--to', 'Kanzlei Nord', '--passphrase', 'env:PP']);
    assert.equal(handed.code, 0, handed.text);
    // A device that never saw the case: no pin, no fingerprint given.
    const freshCfg = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'strip-cfg') };
    // With every sign gone the rewritten case is a valid older case: the
    // failures below come from the signs, not from a broken rewrite.
    const bare = await cli(['case', 'check', await stripSigning(locked, join(root, 'strip-nothing'), 'nothing'), '--json'], freshCfg);
    assert.equal(bare.code, 0, bare.text);
    assert.match(bare.text, /not signed \(made before version 0\.22/u);
    const cases: Array<['statements' | 'key file' | 'device findings' | 'reason', string]> = [
      ['statements', ''],
      ['key file', ''],
      ['device findings', ''],
      ['reason', 'event'],
      ['reason', 'confirmed'],
      ['reason', 'signing-key'],
    ];
    for (const [keep, reason] of cases) {
      const copy = await stripSigning(locked, join(root, `strip-${keep.replace(' ', '-')}-${reason}`), keep, reason);
      const r = await cli(['case', 'check', copy, '--json'], freshCfg);
      assert.notEqual(r.code, 0, `${keep} ${reason}: ${r.text}`);
      assert.match(r.text, /names no signing key, but the case was signed\. Someone removed the key/u, `${keep} ${reason}`);
      assert.doesNotMatch(r.text, /not signed \(made before/u, `${keep} ${reason}`);
      const event = caseEvent(r.out);
      assert.equal(event?.ok, false, `${keep} ${reason}`);
      assert.equal(event?.signature?.state, 'invalid', `${keep} ${reason}`);
      assert.equal(event?.signature?.problem, 'signing-removed', `${keep} ${reason}`);
    }
  });
});

describe('device register lines no signature confirms', () => {
  it('stop case encrypt before anything is written out, also when findings are accepted', async () => {
    const devEnv = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'register-device') };
    await createDevice('geraete-passwort-123', devEnv);
    const key = await unlockDevice('geraete-passwort-123', devEnv);
    const d = join(root, 'forged-register');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    await forgedRegisterLine(d, key.record);
    const check = await checkAnyCase(d);
    assert.deepEqual(check.signatures?.unconfirmedRegister, [2]);
    // "case sign" refuses the same case; encrypting must not bless it either.
    const freshCfg = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'register-cfg') };
    for (const extra of [[], ['--despite-device-findings']]) {
      const target = join(root, `forged-register-locked${extra.length}`);
      let reached = false;
      const err: string[] = [];
      const code = await run(['case', 'encrypt', d, target, '--passphrase', 'env:PP', ...extra, '--lang', 'en', '--no-timestamp', '--no-device'], { ...env, ...freshCfg }, { out: () => undefined, err: (t) => err.push(t) }, {
        pause: async (point) => {
          if (point === 'encrypt-checked') reached = true;
        },
      });
      assert.notEqual(code, 0);
      assert.match(err.join('\n'), /device register lines \(event 2\) that no signature of the case confirms/u);
      assert.equal(reached, false, 'refused on the stored case, before it is written out');
      assert.equal(await exists(target), false, 'nothing was encrypted');
    }
    const de = await cli(['case', 'encrypt', d, join(root, 'forged-register-de'), '--passphrase', 'env:PP'], freshCfg, 'de');
    assert.match(de.text, /Zeilen im Geräte-Register \(Ereignis 2\), die keine Signatur der Akte bestätigt/u);
    // The folder layout is encrypted as it is: the same rule holds there.
    const old = join(root, 'forged-register-folder');
    await initCase(old, {});
    const state = await readCase(old);
    const { input } = deviceInput(state.events, 'add', { record: key.record, confirm: deviceFingerprint(key.record) });
    const next = await nextCaseLine(state.lines[state.lines.length - 1], state.members, { ...input, nonce: randomUUID().replace(/-/gu, ''), at: new Date().toISOString(), caseId: state.info.caseId });
    await appendFile(join(old, 'case-log.jsonl'), `${next.line}\n`);
    const r = await cli(['case', 'encrypt', old, join(root, 'forged-register-folder-locked'), '--passphrase', 'env:PP'], freshCfg);
    assert.notEqual(r.code, 0);
    assert.match(r.text, /device register lines \(event 2\)/u);
    assert.equal(await exists(join(root, 'forged-register-folder-locked', 'seal.jsonl')), false);
    await assert.rejects(encryptCase(old, join(root, 'forged-register-folder-locked-2'), { recipients: [], passphrase: PP, acceptDeviceFindings: true }, undefined, { ...env, ...freshCfg }), (e: unknown) => e instanceof CryptError && e.reason === 'register-unconfirmed');
  });
});

describe('accepting device findings', () => {
  it('lets no other finding through: a file that belongs to no line', async () => {
    const d = join(root, 'despite-orphan');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    await lineWithoutDeviceSignature(d);
    await (await readOcflCase(d)).store.commitLog(new Map([['device-signatures/9.dsig', new TextEncoder().encode('{}\n')]]), new Date());
    const target = join(root, 'despite-orphan-locked');
    const r = await cli(['case', 'encrypt', d, target, '--passphrase', 'env:PP', '--despite-device-findings']);
    assert.notEqual(r.code, 0);
    assert.match(r.text, /not intact/u);
    assert.equal(await exists(join(target, 'seal.jsonl')), false);
    // The reason is named in German too, with the German label.
    const de = await cli(['case', 'encrypt', d, join(root, 'despite-orphan-de'), '--passphrase', 'env:PP', '--despite-device-findings'], {}, 'de');
    assert.notEqual(de.code, 0);
    assert.match(de.text, /nichts wurde verschlüsselt: Ablage \(OCFL\), Datei, die zu keiner Zeile gehört: Akten-Protokoll: device-signatures\/9\.dsig/u);
    assert.doesNotMatch(de.text, /belongs to no line|case log:/u);
  });

  it('lets no other finding through: a changed PDF in the folder layout', async () => {
    const old = join(root, 'despite-changed');
    await initCase(old, {});
    await addToCase(old, await capture(join(root, 'despite-changed-loose')));
    await folderLineWithoutDeviceSignature(old);
    const member = (await readdir(old)).find((x) => x.endsWith('__ptp')) as string;
    const pdf = (await readdir(join(old, member))).find((x) => x.endsWith('.pdf')) as string;
    await appendFile(join(old, member, pdf), 'x');
    const check = await checkAnyCase(old);
    assert.ok(check.changed.length + check.invalid.length > 0 && (check.devices?.problems.length ?? 0) > 0, JSON.stringify({ changed: check.changed, invalid: check.invalid, devices: check.devices?.problems }));
    await assert.rejects(encryptCase(old, join(root, 'despite-changed-locked'), { recipients: [], passphrase: PP, acceptDeviceFindings: true }, undefined, env), (e: unknown) => e instanceof CryptError && e.reason === 'broken');
    const r = await cli(['case', 'encrypt', old, join(root, 'despite-changed-locked-2'), '--passphrase', 'env:PP', '--despite-device-findings']);
    assert.notEqual(r.code, 0);
    assert.equal(await exists(join(root, 'despite-changed-locked-2', 'seal.jsonl')), false);
  });
});

describe('chain stamps that do not fit their line', () => {
  it('are counted in the seal, shown without a key, carried over by rekey, and mark the case as signed', async () => {
    const d = join(root, 'chain-stamps');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    assert.equal((await cli(['case', 'add', d, await capture(join(root, 'chain-stamps-loose'))])).code, 0);
    const state = await readOcflCase(d);
    const m = state.members[0] as NonNullable<(typeof state.members)[0]>;
    await state.store.commitCapture(m.captureId, new Map([['custody/1.2.tsr', Uint8Array.of(0x30)], ['custody/1.late.tsr', Uint8Array.of(0x30)]]), new Date());
    assert.equal((await checkAnyCase(d)).stamps.chainInvalid, 2);
    // A warning only: encrypting is not refused and needs no switch.
    const locked = join(root, 'chain-stamps-locked');
    const made = await cli(['case', 'encrypt', d, locked, '--passphrase', 'env:PP']);
    assert.equal(made.code, 0, made.text);
    assert.match(await readFile(join(locked, 'seal.jsonl'), 'utf8'), /"chainInvalid":2/u);
    const freshCfg = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'chain-stamps-cfg') };
    /** The keyless check shows the count in text (both languages) and JSON, and stays OK. */
    const shows = async (dir: string): Promise<void> => {
      const en = await cli(['case', 'check', dir, '--json'], freshCfg);
      assert.equal(en.code, 0, en.text);
      assert.match(en.text, /2 extra or later time-stamps in the chains of custody do not fit their line\./u);
      const event = en.out.split('\n').map((l) => JSON.parse(l) as { event: string; ok?: boolean; encrypted?: boolean; stamps?: { chainInvalid?: number } }).find((e) => e.event === 'case');
      assert.equal(event?.encrypted, true);
      assert.equal(event?.ok, true);
      assert.equal(event?.stamps?.chainInvalid, 2);
      assert.match((await cli(['case', 'check', dir], freshCfg, 'de')).text, /2 weitere oder nachträgliche Zeitstempel in den Verwahrketten passen nicht zu ihrer Zeile\./u);
    };
    await shows(locked);
    // Rekeying carries the count into the new seal.
    const rekeyed = join(root, 'chain-stamps-rekeyed');
    const r = await cli(['case', 'rekey', locked, rekeyed, '--passphrase', 'env:PP', '--new-passphrase', 'env:PP']);
    assert.equal(r.code, 0, r.text);
    await shows(rekeyed);
    // Only an encrypted case (always signed) has the count: with the key
    // taken out, it alone shows the case was signed.
    const stripped = await stripSigning(locked, join(root, 'chain-stamps-stripped'), 'chain stamps');
    const c = await cli(['case', 'check', stripped, '--json'], freshCfg);
    assert.notEqual(c.code, 0);
    assert.equal(caseEvent(c.out)?.signature?.problem, 'signing-removed');
    assert.equal((await cli(['case', 'check', await stripSigning(locked, join(root, 'chain-stamps-bare'), 'nothing')], freshCfg)).code, 0, 'without the count it passes as an older case');
  });
});
