/**
 * What: Tests what this device remembers of a signed unencrypted case: a
 *   key that was taken out is never replaced by a new one, the remembered
 *   state moves on with every key-holder line, and "case encrypt" goes on
 *   only from that state; in the folder layout and in OCFL storage.
 *   Shared by one test file per layout, so the two run side by side.
 * Why: The device register is only as trustworthy as the remembered state:
 *   a revocation must not vanish by putting back or rebuilding a case.
 * Security/quality: Temporary folders and test configuration folders only;
 *   no network (time-stamps are off).
 */
import './ownhome.ts';
import assert from 'node:assert/strict';
import { cp, mkdir, mkdtemp, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { caseDevice, initCase, plainPinId, removeOrNote, signPlainCase } from '../../src/case.ts';
import { readAnyCase } from '../../src/caseops.ts';
import { pinFile, readPin, SIGNATURES, type Pin, writePin } from '../../src/casesign.ts';
import { createDevice, deviceFingerprint } from '../../src/device.ts';
import { importLegacyCase, initOcflCase, ocflDevice, ocflRemoveOrNote, ocflSign } from '../../src/ocflcase.ts';
import { PLAIN_SIGNING_FILE } from '../../src/plainsign.ts';
import { run } from '../../src/run.ts';

export let root = '';
export let env: NodeJS.ProcessEnv = {};
export let record: Awaited<ReturnType<typeof createDevice>>;
export const SP = 'signatur-passwort-456';
const PP = 'burst swarm slender curve ability various';

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-casepin-'));
  env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg'), SP, PP };
  record = await createDevice('geraete-passwort-123', { PRINT_TO_PDF_CONFIG_DIR: join(root, 'device') });
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** Runs the command line; exit code and error text (test helper). */
export async function cli(args: string[], extra: NodeJS.ProcessEnv = {}, lang = 'en'): Promise<{ code: number; text: string }> {
  const err: string[] = [];
  const code = await run([...args, '--lang', lang, '--no-timestamp', '--no-device'], { ...env, ...extra }, { out: () => undefined, err: (t) => err.push(t) });
  return { code, text: err.join('\n') };
}

/** Runs "case check": exit code, all text and the JSON event (test helper). */
async function check(dir: string, from = env, extra: string[] = []): Promise<{ code: number; text: string; event: Record<string, unknown> }> {
  const lines: string[] = [];
  const text = (t: string): void => void lines.push(t);
  const args = ['case', 'check', dir, '--lang', 'en', '--no-trusted-list', ...extra];
  const code = await run(args, from, { out: text, err: text });
  const json: string[] = [];
  assert.equal(await run([...args, '--json'], from, { out: (t) => json.push(t), err: () => undefined }), code);
  const event = json.flatMap((l) => l.split('\n')).filter((l) => l.startsWith('{')).map((l) => JSON.parse(l) as Record<string, unknown>).find((e) => e['event'] === 'case');
  assert.ok(event !== undefined);
  return { code, text: lines.join('\n'), event };
}

/** Whether a path exists (test helper). */
async function exists(path: string): Promise<boolean> {
  return stat(path).then(() => true, () => false);
}

/** What this device remembers of a case (test helper). */
export async function pinOf(caseId: string, from = env): Promise<Pin | undefined> {
  return (await readPin(plainPinId(caseId), [], from)).pin;
}

/** The steps of a key holder in each layout, so both run the same tests. */
const LAYOUTS = {
  folder: { init: initCase, device: caseDevice, sign: signPlainCase, note: removeOrNote },
  ocfl: { init: initOcflCase, device: ocflDevice, sign: ocflSign, note: ocflRemoveOrNote },
} as const;

/**
 * What: Defines the tests for one layout.
 * Why: The rules are the same in both, so the tests are, too.
 * Security/quality: Each case gets its own folders.
 */
export function casePinTests(layout: 'folder' | 'ocfl'): void {
  const { init, device, sign, note } = LAYOUTS[layout];
  const add = async (dir: string): Promise<void> => void (await device(dir, 'add', { passphrase: SP, record, confirm: deviceFingerprint(record), env }));

  describe(`what this device remembers of a signed case (${layout})`, () => {
    it('is not replaced by a new key when the key was taken out', async () => {
      // A signed case with a register line, rebuilt without key, statements
      // and register; no secret is needed for that.
      const source = join(root, `lost-${layout}-source`);
      const made = await initCase(source, { signingPassphrase: SP, env });
      await caseDevice(source, 'add', { passphrase: SP, record, confirm: deviceFingerprint(record), env });
      const { signing: _signing, ...info } = JSON.parse(await readFile(join(source, 'case.json'), 'utf8')) as Record<string, unknown>;
      await writeFile(join(source, 'case.json'), `${JSON.stringify(info, null, 2)}\n`);
      const log = join(source, 'case-log.jsonl');
      await writeFile(log, `${(await readFile(log, 'utf8')).split('\n')[0] as string}\n`);
      await rm(join(source, SIGNATURES), { recursive: true });
      await rm(join(source, PLAIN_SIGNING_FILE));
      const d = layout === 'folder' ? source : join(root, `lost-${layout}`);
      if (layout === 'ocfl') await importLegacyCase(source, d, { env: { PRINT_TO_PDF_CONFIG_DIR: join(root, 'elsewhere') } });
      const known = await pinOf(made.caseId);
      assert.equal(known?.seq, 2);
      const target = join(root, `lost-${layout}-locked`);
      const encryptRefused = async (): Promise<void> => {
        const r = await cli(['case', 'encrypt', d, target, '--passphrase', 'env:PP']);
        assert.notEqual(r.code, 0);
        assert.match(r.text, /knows the case as signed/u);
        assert.equal(await exists(target), false, 'nothing was encrypted');
      };
      // An honest working copy looks the same: "case check" only warns.
      const warned = await check(d);
      assert.deepEqual([warned.code, warned.event['ok'], warned.event['remembered']], [0, true, 'no-key'], warned.text);
      assert.match(warned.text, /someone removed the key, or this is a working copy/u);
      await encryptRefused();
      const json = await readFile(join(d, 'case.json'), 'utf8');
      await assert.rejects(sign(d, SP, new Date(), env), /knows the case as signed/u);
      // A state this device only took on at first contact counts as well.
      const seen = { PRINT_TO_PDF_CONFIG_DIR: join(root, `lost-${layout}-seen`) };
      await writePin(plainPinId(made.caseId), [], { ...(known as Pin), verified: false }, seen);
      await assert.rejects(sign(d, SP, new Date(), seen), /knows the case as signed/u);
      assert.equal(await readFile(join(d, 'case.json'), 'utf8'), json, 'no key was made');
      assert.deepEqual(await pinOf(made.caseId), known, 'nothing was remembered');
      if (layout === 'ocfl') assert.notEqual((await cli(['case', 'sign', d, '--signing-passphrase', 'env:SP'])).code, 0);
      await encryptRefused();
    });

    it('does not stop "case sign" from giving a case that was never signed a key', async () => {
      const d = join(root, `never-${layout}`);
      const { caseId } = await init(d, { env });
      const signed = await sign(d, SP, new Date(), env);
      assert.equal(signed.created, true);
      assert.deepEqual([(await pinOf(caseId))?.fingerprint, (await pinOf(caseId))?.verified], [signed.fingerprint, true]);
    });

    it('moves on with every key-holder line, so an older copy put back is refused', async () => {
      const d = join(root, `back-${layout}`);
      const made = await init(d, { signingPassphrase: SP, env });
      await add(d);
      assert.equal((await pinOf(made.caseId))?.seq, 2);
      const old = join(root, `back-${layout}-old`);
      await cp(d, old, { recursive: true });
      await device(d, 'revoke', { passphrase: SP, deviceId: record.deviceId, reason: 'lost', env });
      const known = await pinOf(made.caseId);
      assert.deepEqual([known?.seq, known?.verified], [3, true]);
      await rm(d, { recursive: true });
      await cp(old, d, { recursive: true });
      await assert.rejects(sign(d, SP, new Date(), env), /does not continue the state this device saw last/u);
      for (const [n, extra] of [[], ['--case-fingerprint', made.fingerprint as string], ['--case-fingerprint', made.fingerprint as string, '--replace-pin']].entries()) {
        const target = join(root, `back-${layout}-locked-${n}`);
        const r = await cli(['case', 'encrypt', d, target, '--passphrase', 'env:PP', ...extra]);
        assert.notEqual(r.code, 0);
        assert.match(r.text, /rolled back or replaced/u);
        assert.equal(await exists(target), false, 'nothing was encrypted');
      }
      assert.deepEqual(await pinOf(made.caseId), known, 'the remembered state stays');
      if (layout === 'folder') {
        // Moving it into OCFL storage signs it anew: refused as well.
        await assert.rejects(importLegacyCase(d, join(root, 'back-moved'), { signingPassphrase: SP, env }), /does not continue the state this device saw last/u);
        assert.equal(await exists(join(root, 'back-moved', 'case.json')), false);
        assert.deepEqual(await pinOf(made.caseId), known);
      }
    });

    it('is compared by "case check", which never changes it', async () => {
      const d = join(root, `check-${layout}`);
      const made = await init(d, { signingPassphrase: SP, env });
      await add(d);
      const old = join(root, `check-${layout}-old`);
      await cp(d, old, { recursive: true });
      await device(d, 'revoke', { passphrase: SP, deviceId: record.deviceId, reason: 'lost', env });
      const store = pinFile(env);
      const before = await readFile(store, 'utf8');
      assert.deepEqual([(await check(d)).code, (await check(d)).event['remembered']], [0, 'continues']);
      // Also with a state this device only took on at first contact.
      const seen = { PRINT_TO_PDF_CONFIG_DIR: join(root, `check-${layout}-seen`) };
      await writePin(plainPinId(made.caseId), [], { ...(await pinOf(made.caseId) as Pin), verified: false }, seen);
      const attempts: [NodeJS.ProcessEnv, string[]][] = [[env, []], [seen, []], [env, ['--replace-pin']], [env, ['--case-fingerprint', made.fingerprint as string]], [env, ['--case-fingerprint', made.fingerprint as string, '--replace-pin']]];
      for (const [from, extra] of attempts) {
        const r = await check(old, from, extra);
        assert.deepEqual([r.code, r.event['ok'], r.event['remembered']], [1, false, 'rolled-back'], r.text);
        assert.match(r.text, /rolled back or replaced.*the old case that stayed after "case migrate"/u);
        assert.doesNotMatch(r.text, /^OK/mu);
      }
      // Another fingerprint remembered under the same case identifier.
      const swapped = JSON.parse(before) as { cases: Record<string, Pin> };
      const id = plainPinId(made.caseId);
      swapped.cases[id] = { ...(swapped.cases[id] as Pin), fingerprint: 'ptp-fp1-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa' };
      const otherCfg = { PRINT_TO_PDF_CONFIG_DIR: join(root, `check-${layout}-other`) };
      await mkdir(otherCfg.PRINT_TO_PDF_CONFIG_DIR);
      const otherText = JSON.stringify(swapped);
      await writeFile(pinFile(otherCfg), otherText);
      const other = await check(d, otherCfg);
      assert.deepEqual([other.code, other.event['ok'], other.event['remembered']], [1, false, 'other-fingerprint'], other.text);
      assert.match(other.text, /remembers another fingerprint/u);
      assert.equal(await readFile(pinFile(otherCfg), 'utf8'), otherText);
      // A device without a remembered state: a note, and none is stored.
      const fresh = { PRINT_TO_PDF_CONFIG_DIR: join(root, `check-${layout}-fresh`) };
      const first = await check(d, fresh);
      assert.deepEqual([first.code, first.event['remembered']], [0, 'none'], first.text);
      assert.match(first.text, /the last line is event 3 /u);
      assert.equal(await exists(pinFile(fresh)), false, 'nothing was stored');
      // Damaged as a whole, or only in the entry of this case.
      for (const broken of ['{', JSON.stringify({ cases: { [id]: {} } })]) {
        await writeFile(pinFile(otherCfg), broken);
        const damaged = await check(d, otherCfg);
        assert.deepEqual([damaged.code, damaged.event['ok'], damaged.event['remembered']], [0, true, 'unreadable'], damaged.text);
        assert.match(damaged.text, /was not checked whether the case was rolled back/u);
        assert.equal(await readFile(pinFile(otherCfg), 'utf8'), broken);
      }
      assert.equal(await readFile(store, 'utf8'), before, 'the remembered states are unchanged');
    });

    it('takes on a new fingerprint in "case check" only for that run', async () => {
      // This device remembers another key for the same case identifier.
      const d = join(root, `renew-${layout}`);
      const made = await init(d, { signingPassphrase: SP, env });
      const cfg = { PRINT_TO_PDF_CONFIG_DIR: join(root, `renew-${layout}-cfg`) };
      const pin = await pinOf(made.caseId) as Pin;
      await mkdir(cfg.PRINT_TO_PDF_CONFIG_DIR);
      const text = JSON.stringify({ cases: { [plainPinId(made.caseId)]: { ...pin, fingerprint: 'ptp-fp1-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa' } } });
      await writeFile(pinFile(cfg), text);
      const given = ['--case-fingerprint', made.fingerprint as string];
      const refused = await check(d, cfg, given);
      assert.deepEqual([refused.code, refused.event['remembered']], [1, 'other-fingerprint'], refused.text);
      const asked = await check(d, cfg, [...given, '--replace-pin']);
      assert.deepEqual([asked.code, asked.event['remembered']], [0, 'none'], asked.text);
      assert.equal(await readFile(pinFile(cfg), 'utf8'), text, 'a check stores nothing');
    });

    it('raises no alarm when the case went on elsewhere and came back', async () => {
      const elsewhere = { PRINT_TO_PDF_CONFIG_DIR: join(root, `grown-${layout}-cfg`) };
      const d = join(root, `grown-${layout}`);
      await init(d, { signingPassphrase: SP, env });
      await note(d, 'note', { note: 'written elsewhere' });
      await device(d, 'add', { passphrase: SP, record, confirm: deviceFingerprint(record), env: elsewhere });
      const r = await check(d);
      assert.deepEqual([r.code, r.event['ok'], r.event['remembered']], [0, true, 'continues'], r.text);
      // A case that was never signed is checked as before.
      const plain = join(root, `grown-${layout}-plain`);
      await init(plain, { env });
      const p = await check(plain);
      assert.deepEqual([p.code, 'remembered' in p.event], [0, false], p.text);
    });

    it('is required by "case encrypt" without register lines, too', async () => {
      const d = join(root, `plain-back-${layout}`);
      const made = await init(d, { signingPassphrase: SP, env });
      const old = join(root, `plain-back-${layout}-old`);
      await cp(d, old, { recursive: true });
      await note(d, 'note', { note: 'later' });
      await sign(d, SP, new Date(), env);
      await rm(d, { recursive: true });
      await cp(old, d, { recursive: true });
      const target = join(root, `plain-back-${layout}-locked`);
      const r = await cli(['case', 'encrypt', d, target, '--passphrase', 'env:PP', '--case-fingerprint', made.fingerprint as string]);
      assert.notEqual(r.code, 0);
      assert.match(r.text, /rolled back or replaced/u);
      assert.equal(await exists(target), false, 'nothing was encrypted');
    });

    it('keeps the line and says so when the new state cannot be stored', async () => {
      const own = { PRINT_TO_PDF_CONFIG_DIR: join(root, `full-${layout}`) };
      const d = join(root, `full-${layout}-case`);
      const made = await init(d, { signingPassphrase: SP, env: own });
      // The settings folder goes away after the check, before storing.
      const away = `${own.PRINT_TO_PDF_CONFIG_DIR}-away`;
      const r = await device(d, 'add', {
        passphrase: SP, record, confirm: deviceFingerprint(record), env: own,
        stamp: async () => {
          await rename(own.PRINT_TO_PDF_CONFIG_DIR, away);
          await writeFile(own.PRINT_TO_PDF_CONFIG_DIR, '');
          return undefined;
        },
      });
      assert.ok((r.pinFailed ?? '') !== '');
      assert.deepEqual((await readAnyCase(d)).events.map((e) => e.action), ['opened', 'device-added']);
      assert.equal((await pinOf(made.caseId, { PRINT_TO_PDF_CONFIG_DIR: away }))?.seq, 1);
    });

    it('is asked for by naming the last line and the devices when only the fingerprint is given', async () => {
      const d = join(root, `compare-${layout}`);
      const made = await init(d, { signingPassphrase: SP, env });
      await add(d);
      await device(d, 'revoke', { passphrase: SP, deviceId: record.deviceId, reason: 'lost', env });
      const last = (await readAnyCase(d)).events[2];
      const elsewhere = { PRINT_TO_PDF_CONFIG_DIR: join(root, `compare-${layout}-cfg`) };
      const args = (n: number): string[] => ['case', 'encrypt', d, join(root, `compare-${layout}-locked-${n}`), '--passphrase', 'env:PP', '--case-fingerprint', made.fingerprint as string];
      const first = await cli(args(1), elsewhere);
      assert.equal(first.code, 0, first.text);
      assert.ok(first.text.includes(`the last line is event 3 of ${last?.at ?? '-'}; registered devices: none; revoked devices: ${record.deviceId}.`), first.text);
      // Now the state is remembered, and nothing needs comparing.
      const second = await cli(args(2), elsewhere);
      assert.equal(second.code, 0, second.text);
      assert.doesNotMatch(second.text, /cannot tell an older version/u);
    });
  });
}
