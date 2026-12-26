/**
 * What: Tests that "case encrypt" takes the device register it checked,
 *   when the signed case is exchanged for an older state meanwhile. Shared
 *   by one test file per layout, so the slow signing runs side by side.
 * Why: A revocation must not get lost between the check and the locking.
 * Security/quality: Temporary folders and a test configuration folder only;
 *   no network (time-stamps are off).
 */
import './ownhome.ts';
import assert from 'node:assert/strict';
import { cp, mkdtemp, readdir, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { caseDevice, initCase, plainPinId, removeOrNote } from '../../src/case.ts';
import { readAnyCase } from '../../src/caseops.ts';
import { pinAt, writePin } from '../../src/casesign.ts';
import { createDevice, deviceFingerprint } from '../../src/device.ts';
import { initOcflCase, ocflDevice, ocflRemoveOrNote, readOcflCase } from '../../src/ocflcase.ts';
import { encryptWith, exchange, openedLines, PP, useOwnTemp } from './encryptswap.ts';

const SP = 'signatur-passwort-456';
const LAYOUTS = {
  folder: { init: initCase, device: caseDevice, note: removeOrNote },
  ocfl: { init: initOcflCase, device: ocflDevice, note: ocflRemoveOrNote },
} as const;

/**
 * What: Defines the tests for one layout.
 * Why: The rules are the same in both, so the tests are, too.
 * Security/quality: One signed case, copied for each state it is needed in.
 */
export function signedEncryptTests(layout: 'folder' | 'ocfl'): void {
  const { init, device, note } = LAYOUTS[layout];
  let root = '';
  const restoreTemp = useOwnTemp();
  before(async () => {
    root = await mkdtemp(join(tmpdir(), 'ptp-encsigned-'));
  });
  after(async () => {
    if (root !== '') await rm(root, { recursive: true, force: true });
    await restoreTemp();
  });
  const exists = (path: string): Promise<boolean> => stat(path).then(() => true, () => false);

  describe(`the device register that is encrypted (${layout})`, () => {
    it('is the checked one, and only under the right fingerprint', async () => {
      const env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg'), PP };
      const record = await createDevice('geraete-passwort-123', { PRINT_TO_PDF_CONFIG_DIR: join(root, 'device') });
      const d = join(root, 'case');
      const made = await init(d, { signingPassphrase: SP, env });
      await device(d, 'add', { passphrase: SP, record, confirm: deviceFingerprint(record), env });
      // An older state with as many lines: a note instead of the revocation.
      const older = join(root, 'older');
      await cp(d, older, { recursive: true });
      await device(d, 'revoke', { passphrase: SP, deviceId: record.deviceId, reason: 'lost', env });
      await note(older, 'note', { note: 'instead of the revocation' });
      if (layout === 'ocfl') assert.deepEqual(await versions(older), await versions(d), 'the same version names');
      let n = 0;
      const attempt = async (at: Parameters<typeof encryptWith>[3], extra: string[] = [], from: NodeJS.ProcessEnv = env): Promise<{ code: number; text: string; reached: string[]; target: string }> => {
        n += 1;
        const target = join(root, `locked-${n}`);
        return { ...(await encryptWith(d, target, from, at, extra)), target };
      };
      for (const point of ['encrypt-copied', 'encrypt-checked', 'encrypt-written']) {
        const r = await attempt({ [point]: () => exchange(d, older) });
        assert.notEqual(r.code, 0, point);
        assert.match(r.text, /The case changed while it was being checked/u, point);
        assert.equal(await exists(r.target), false, `${point}: nothing was encrypted`);
        await exchange(d, older);
      }
      // A device that never saw the case: a wrong or empty fingerprint
      // stops it, none at all stops it, the right one lets it through.
      const fresh = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'fresh'), PP };
      const fingerprint = made.fingerprint as string;
      for (const extra of [[], ['--case-fingerprint', fingerprint.replace(/.$/u, (c) => (c === 'a' ? 'b' : 'a'))], ['--case-fingerprint', '']]) {
        const r = await attempt({}, extra, fresh);
        assert.notEqual(r.code, 0, extra.join(' '));
        assert.equal(await exists(r.target), false, `${extra.join(' ')}: nothing was encrypted`);
      }
      const back = { 'encrypt-copied': () => exchange(d, older), 'encrypt-written': () => exchange(d, older) };
      // The fingerprint given is enough; nothing is remembered before the
      // encrypted case is done.
      const pins = join(root, 'fresh', 'case-pins.json');
      const r = await attempt({ ...back, 'encrypt-locking': async () => assert.equal(await exists(pins), false) }, ['--case-fingerprint', fingerprint], fresh);
      assert.equal(r.code, 0, r.text);
      const lines = await openedLines(r.target, join(root, 'open'));
      assert.deepEqual(lines.slice(0, 3), (await readAnyCase(d)).lines, 'the checked lines, with the revocation');
      // The pin store never names the temporary copy.
      const stored = await readFile(pins, 'utf8');
      assert.ok(stored.includes(made.caseId));
      assert.doesNotMatch(stored, /ptp-case-/u);
      if (layout === 'folder') return;
      // Copied with a file that belongs to no line, and the clean state in
      // its place only while the check runs: the copy is what is checked.
      const planted = join(root, 'planted');
      await cp(d, planted, { recursive: true });
      await (await readOcflCase(planted)).store.commitLog(new Map([['signatures/9.json', new TextEncoder().encode('{}')]]), new Date());
      await exchange(d, planted);
      const hidden = await attempt({ 'encrypt-copied': () => exchange(d, planted), 'encrypt-written': () => exchange(d, planted) });
      assert.notEqual(hidden.code, 0);
      assert.match(hidden.text, /changed while|not intact/u);
      assert.ok(!hidden.reached.includes('encrypt-checked'), 'found by the check of the copy');
    });

    it('is not taken from an older state that is only exchanged for the current one during the check', async () => {
      // Signed, without any device: only the remembered state can tell.
      const env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg-older'), PP };
      const d = join(root, 'plain');
      const made = await init(d, { signingPassphrase: SP, env });
      const older = join(root, 'plain-older');
      await cp(d, older, { recursive: true });
      await note(d, 'note', { note: 'later' });
      await writePin(plainPinId(made.caseId), [], pinAt(made.fingerprint as string, (await readAnyCase(d)).lines, true), env);
      await exchange(d, older);
      const target = join(root, 'plain-locked');
      const r = await encryptWith(d, target, env, { 'encrypt-copied': () => exchange(d, older), 'encrypt-written': () => exchange(d, older) });
      assert.notEqual(r.code, 0);
      assert.ok(!r.reached.includes('encrypt-checked'), 'found on the copy');
      assert.equal(await exists(target), false);
    });
  });
}

/** The version folders of the case log's object (test helper). */
async function versions(dir: string): Promise<string[]> {
  return (await readdir(join(dir, 'ocfl'), { recursive: true })).filter((n) => /(^|[\\/])v\d+$/u.test(n)).sort();
}
