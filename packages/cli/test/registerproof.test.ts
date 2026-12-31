/**
 * What: Tests which device register lines "case encrypt" takes along: only
 *   those the case's own signature confirms, under a signing key this
 *   device knows as verified; in the folder layout and in OCFL storage.
 * Why: The new encrypted case signs the register under a new key, so a line
 *   someone else wrote must never get there, while a rightly signed case
 *   must stay encryptable.
 * Security/quality: Temporary folders and test configuration folders only;
 *   no network (time-stamps are off).
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { appendFile, cp, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before as beforeAll, describe, it } from 'node:test';
import { nextCaseLine } from '@print-to-pdf/core';
import { checkCase, deviceInput, initCase, plainPinId, proofCovers, proveFolderRegister, readCase, registerProof } from '../src/case.ts';
import { CryptError, encryptCase } from '../src/casecrypt.ts';
import { checkAnyCase, readAnyCase } from '../src/caseops.ts';
import { pinAt, SIGNATURES, writePin } from '../src/casesign.ts';
import { createDevice, deviceFingerprint } from '../src/device.ts';
import { initOcflCase, proveOcflRegister, readOcflCase } from '../src/ocflcase.ts';
import { signLogState } from '../src/plainsign.ts';
import { run } from '../src/run.ts';
import { keyWithoutStatement } from './support/plainkey.ts';

let root = '';
let env: NodeJS.ProcessEnv = {};
const SP = 'signatur-passwort-456';
const PP = 'burst swarm slender curve ability various';

beforeAll(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-regproof-'));
  env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg'), SP, PP };
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** Runs the command line; exit code and error text (test helper). */
async function cli(args: string[], extra: NodeJS.ProcessEnv = {}): Promise<{ code: number; text: string }> {
  const err: string[] = [];
  const code = await run([...args, '--lang', 'en', '--no-timestamp', '--no-device'], { ...env, ...extra }, { out: () => undefined, err: (t) => err.push(t) });
  return { code, text: err.join('\n') };
}

/** Whether a path exists (test helper). */
async function exists(path: string): Promise<boolean> {
  return stat(path).then(() => true, () => false);
}

describe('device register lines the signature of the case confirms', () => {
  it('go along with case encrypt on the device the case was made on', async () => {
    const devEnv = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'signed-register-device') };
    const record = await createDevice('geraete-passwort-123', devEnv);
    const file = join(root, 'signed-register-device.json');
    await writeFile(file, JSON.stringify(record));
    const d = join(root, 'signed-register');
    assert.equal((await cli(['case', 'init', d, '--signing-passphrase', 'env:SP'])).code, 0);
    const added = await cli(['case', 'device', d, 'add', file, '--confirm', deviceFingerprint(record), '--signing-passphrase', 'env:SP']);
    assert.equal(added.code, 0, added.text);
    const check = await checkAnyCase(d);
    assert.equal(check.ok, true);
    assert.equal(check.signatures?.unconfirmedRegister, undefined);
    // The device the case was made on knows the fingerprint.
    const locked = join(root, 'signed-register-locked');
    const made = await cli(['case', 'encrypt', d, locked, '--passphrase', 'env:PP']);
    assert.equal(made.code, 0, made.text);
    assert.equal((await cli(['case', 'check', locked])).code, 0);
    // A second line without its own statement stops the signed case.
    const other = await createDevice('geraete-passwort-123', { PRINT_TO_PDF_CONFIG_DIR: join(root, 'signed-register-device-2') });
    const state = await readOcflCase(d);
    const { input } = deviceInput(state.events, 'add', { record: other, confirm: deviceFingerprint(other) });
    const next = await nextCaseLine(state.lines[state.lines.length - 1], state.members, { ...input, nonce: randomUUID().replace(/-/gu, ''), at: new Date().toISOString(), caseId: state.store.info.caseId });
    await state.store.commitLog(new Map([[`log/${state.lines.length + 1}.jsonl`, new TextEncoder().encode(`${next.line}\n`)]]), new Date());
    const forged = join(root, 'signed-register-forged');
    assert.notEqual((await cli(['case', 'encrypt', d, forged, '--passphrase', 'env:PP', '--despite-device-findings'])).code, 0);
    assert.equal(await exists(forged), false, 'nothing was encrypted');
  });
});

describe('the device register of a signed case', () => {
  /**
   * Makes a case with a device register line and a signing key made after
   * it, in either layout: what an owner's case looks like, and just as well
   * one in which someone else put the line and a key of their own (test
   * helper).
   */
  async function signedAfterwards(layout: 'folder' | 'ocfl', dir: string, purpose: 'keyholder-line' | 'state'): Promise<{ caseId: string; fingerprint: string; lines: readonly string[] }> {
    const record = await createDevice('geraete-passwort-123', { PRINT_TO_PDF_CONFIG_DIR: `${dir}-device` });
    if (layout === 'folder') await initCase(dir, {});
    else await initOcflCase(dir, {});
    const before = await readAnyCase(dir);
    const { input } = deviceInput(before.events, 'add', { record, confirm: deviceFingerprint(record) });
    const next = await nextCaseLine(before.lines[0], before.members, { ...input, nonce: randomUUID().replace(/-/gu, ''), at: new Date().toISOString(), caseId: before.caseId });
    const lines = [...before.lines, next.line];
    // Key and statement are made in the folder layout; for OCFL in a folder
    // of their own, and then put into the storage.
    const work = layout === 'folder' ? dir : await mkdtemp(join(root, 'signing-'));
    if (layout === 'ocfl') await cp(join(dir, 'case.json'), join(work, 'case.json'));
    const key = await keyWithoutStatement(work, before.caseId, SP);
    const caseJson = new Uint8Array(await readFile(join(work, 'case.json')));
    await signLogState(work, before.caseId, lines, caseJson, key.secretKey, new Date().toISOString(), purpose);
    if (layout === 'folder') await appendFile(join(dir, 'case-log.jsonl'), `${next.line}\n`);
    else {
      await writeFile(join(dir, 'case.json'), caseJson);
      await (await readOcflCase(dir)).store.commitLog(new Map([['log/2.jsonl', new TextEncoder().encode(`${next.line}\n`)], ['signatures/2.json', new Uint8Array(await readFile(join(work, SIGNATURES, '2.json')))]]), new Date());
    }
    return { caseId: before.caseId, fingerprint: key.fingerprint, lines };
  }

  for (const layout of ['folder', 'ocfl'] as const) {
    it(`goes along only under a signing key verified on this device (${layout})`, async () => {
      const d = join(root, `anchor-${layout}`);
      const { caseId, fingerprint, lines } = await signedAfterwards(layout, d, 'keyholder-line');
      const check = await checkAnyCase(d);
      assert.equal(check.ok, true, JSON.stringify(check));
      let n = 0;
      const encrypt = async (cfg: string, ...extra: string[]): Promise<{ code: number; text: string; target: string }> => {
        n += 1;
        const target = join(root, `anchor-${layout}-locked-${n}`);
        return { ...(await cli(['case', 'encrypt', d, target, '--passphrase', 'env:PP', '--despite-device-findings', ...extra], { PRINT_TO_PDF_CONFIG_DIR: cfg })), target };
      };
      const refused = async (cfg: string, why: RegExp, ...extra: string[]): Promise<void> => {
        const r = await encrypt(cfg, ...extra);
        assert.notEqual(r.code, 0);
        assert.match(r.text, why);
        assert.equal(await exists(r.target), false, 'nothing was encrypted');
      };
      // Never seen, and only remembered from a first contact.
      const fresh = join(root, `anchor-${layout}-fresh`);
      await refused(fresh, /does not know its fingerprint as verified/u);
      const first = join(root, `anchor-${layout}-first`);
      await writePin(plainPinId(caseId), [], pinAt(fingerprint, lines, false), { PRINT_TO_PDF_CONFIG_DIR: first });
      await refused(first, /does not know its fingerprint as verified/u);
      // Another key remembered as verified: someone put in their own.
      const other = join(root, `anchor-${layout}-other`);
      await writePin(plainPinId(caseId), [], pinAt(fingerprint.replace(/.$/u, (c) => (c === 'a' ? 'b' : 'a')), lines, true), { PRINT_TO_PDF_CONFIG_DIR: other });
      await refused(other, /pinned/u);
      await refused(other, /pinned/u, '--case-fingerprint', fingerprint);
      // The same key, but a log this device saw going on differently.
      const rolled = join(root, `anchor-${layout}-rolled`);
      await writePin(plainPinId(caseId), [], pinAt(fingerprint, [...lines, 'a later line'], true), { PRINT_TO_PDF_CONFIG_DIR: rolled });
      await refused(rolled, /rolled back or replaced/u);
      await refused(rolled, /rolled back or replaced/u, '--case-fingerprint', fingerprint);
      // A fingerprint that is not the case's.
      await refused(fresh, /expected/u, '--case-fingerprint', fingerprint.replace(/.$/u, (c) => (c === 'a' ? 'b' : 'a')));
      // Verified: remembered as such, given now, or replaced on purpose.
      const known = join(root, `anchor-${layout}-known`);
      await writePin(plainPinId(caseId), [], pinAt(fingerprint, lines, true), { PRINT_TO_PDF_CONFIG_DIR: known });
      const all = [await encrypt(known), await encrypt(join(root, `anchor-${layout}-given`), '--case-fingerprint', fingerprint), await encrypt(other, '--case-fingerprint', fingerprint, '--replace-pin')];
      for (const [i, r] of all.entries()) {
        assert.equal(r.code, 0, r.text);
        // Where no state counts, the user is shown what to compare: also when
        // another fingerprint was remembered and is replaced.
        assert.equal(/the last line is event/u.test(r.text), i > 0, r.text);
        assert.equal((await cli(['case', 'check', r.target], { PRINT_TO_PDF_CONFIG_DIR: join(root, `anchor-${layout}-check-${i}`) })).code, 0);
      }
    });

    it(`is proven by itself, whatever was checked before (${layout})`, async () => {
      // The command line asks the guard of the case first; the proof must
      // not rely on that.
      const d = join(root, `alone-${layout}`);
      const { caseId, fingerprint, lines } = await signedAfterwards(layout, d, 'keyholder-line');
      const wrong = fingerprint.replace(/.$/u, (c) => (c === 'a' ? 'b' : 'a'));
      const prove = async (cfg: string, anchor: { caseFingerprint?: string; replacePin?: boolean } = {}): Promise<unknown> => {
        const from = { PRINT_TO_PDF_CONFIG_DIR: join(root, `alone-${layout}-${cfg}`) };
        return layout === 'ocfl' ? proveOcflRegister(d, anchor, from) : proveFolderRegister(d, await readCase(d), anchor, from);
      };
      const remember = (cfg: string, fp: string, seen: readonly string[]): Promise<void> => writePin(plainPinId(caseId), [], pinAt(fp, seen, true), { PRINT_TO_PDF_CONFIG_DIR: join(root, `alone-${layout}-${cfg}`) });
      await remember('other', wrong, lines);
      await remember('rolled', fingerprint, [...lines, 'a later line']);
      await assert.rejects(prove('fresh', { caseFingerprint: wrong }), /expected/u);
      await assert.rejects(prove('other'), /pinned/u);
      await assert.rejects(prove('other', { caseFingerprint: fingerprint }), /pinned/u);
      for (const anchor of [{}, { caseFingerprint: fingerprint }, { caseFingerprint: fingerprint, replacePin: true }]) await assert.rejects(prove('rolled', anchor), /rolled back or replaced/u);
      const proof = registerProof(caseId, lines);
      assert.deepEqual(await prove('fresh', { caseFingerprint: fingerprint }), proof);
      assert.deepEqual(await prove('other', { caseFingerprint: fingerprint, replacePin: true }), proof);
    });

    it(`does not go along when only the state was signed (${layout})`, async () => {
      const d = join(root, `state-only-${layout}`);
      const { fingerprint } = await signedAfterwards(layout, d, 'state');
      // The proof itself refuses, whatever was checked before it.
      const proving = layout === 'ocfl' ? proveOcflRegister(d, { caseFingerprint: fingerprint }, env) : proveFolderRegister(d, await readCase(d), { caseFingerprint: fingerprint }, env);
      await assert.rejects(proving, /key-holder line without its signature/u);
      const target = join(root, `state-only-${layout}-locked`);
      const r = await cli(['case', 'encrypt', d, target, '--passphrase', 'env:PP', '--despite-device-findings', '--case-fingerprint', fingerprint]);
      assert.notEqual(r.code, 0);
      assert.equal(await exists(target), false, 'nothing was encrypted');
    });
  }

  it('is known as that of an opened working copy by any line only an encrypted case writes', async () => {
    const record = await createDevice('geraete-passwort-123', { PRINT_TO_PDF_CONFIG_DIR: join(root, 'copy-device') });
    const inputs = {
      'opened-read': { action: 'opened-read' as const },
      rekeyed: { action: 'rekeyed' as const, otherCase: { caseId: randomUUID(), root: 'a'.repeat(64) } },
      'shares-created': { action: 'shares-created' as const, shares: { k: 2, n: 3 } },
      note: { action: 'note' as const, note: 'an ordinary line' },
    };
    for (const [name, extra] of Object.entries(inputs)) {
      const d = join(root, `copy-${name}`);
      await initCase(d, {});
      for (const input of [(events: Awaited<ReturnType<typeof readCase>>['events']) => deviceInput(events, 'add', { record, confirm: deviceFingerprint(record) }).input, () => extra]) {
        const state = await readCase(d);
        const next = await nextCaseLine(state.lines[state.lines.length - 1], state.members, { ...input(state.events), nonce: randomUUID().replace(/-/gu, ''), at: new Date().toISOString(), caseId: state.info.caseId });
        await appendFile(join(d, 'case-log.jsonl'), `${next.line}\n`);
      }
      await assert.rejects(proveFolderRegister(d, await readCase(d), {}, env), (e: unknown) => e instanceof CryptError && e.reason === (name === 'note' ? 'register-unconfirmed' : 'register-working-copy'), name);
    }
  });

  it('must be proven also when no register line is left to prove', async () => {
    // A proof made for a case with a register, and a folder in which the
    // register line is missing: nothing in it asks for a proof any more.
    const d = join(root, 'proof-empty');
    const { caseId, lines } = await signedAfterwards('folder', d, 'keyholder-line');
    const without = join(root, 'proof-empty-without');
    await initCase(without, {});
    const state = await readCase(without);
    const attempt = (proof: ReturnType<typeof registerProof>, n: number): Promise<unknown> => encryptCase(without, join(root, `proof-empty-locked-${n}`), { recipients: [], passphrase: PP }, undefined, env, proof);
    await assert.rejects(attempt(registerProof(caseId, lines), 1), (e: unknown) => e instanceof CryptError && e.reason === 'register-unconfirmed');
    assert.equal(await exists(join(root, 'proof-empty-locked-1')), false);
    await attempt(registerProof(state.info.caseId, state.lines), 2);
    // In OCFL storage a case without register lines has a proof as well.
    const o = join(root, 'proof-empty-ocfl');
    await initOcflCase(o, {});
    const stored = await readOcflCase(o);
    assert.deepEqual(await proveOcflRegister(o, {}, env), registerProof(stored.store.info.caseId, stored.lines));
  });

  it('is vouched for only on the very lines that were checked', async () => {
    const d = join(root, 'proof-lines');
    const { caseId, lines } = await signedAfterwards('folder', d, 'keyholder-line');
    const proof = registerProof(caseId, lines);
    assert.equal(proofCovers(proof, caseId, lines, [2]), true);
    assert.equal(proofCovers(proof, caseId, [...lines, 'later'], [2]), true, 'lines may follow');
    assert.equal(proofCovers(proof, caseId, [...lines, 'later'], [2, 3]), false, 'but no register line');
    assert.equal(proofCovers(proof, caseId, [lines[0] as string, 'other'], [2]), false);
    assert.equal(proofCovers(proof, caseId, lines.slice(0, 1), []), false);
    assert.equal(proofCovers(proof, 'another case', lines, [2]), false);
    // Encrypting asks exactly this.
    assert.equal((await checkCase(d)).ok, true);
    await assert.rejects(encryptCase(d, join(root, 'proof-lines-locked'), { recipients: [], passphrase: PP }, undefined, env, registerProof(caseId, lines.slice(0, 1))), (e: unknown) => e instanceof CryptError && e.reason === 'register-unconfirmed');
  });
});
