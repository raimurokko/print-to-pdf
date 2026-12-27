/**
 * What: Tests what "case encrypt" compares and remembers for a signed case,
 *   mostly without a device register, and what the check before writing into
 *   a case remembers. Shared by one test file per layout, so the
 *   slow signing runs side by side.
 * Why: A run that was refused must leave the remembered state as it was, or
 *   the real case would look rolled back afterwards. And without register
 *   lines nothing but this comparison stops a case under another key.
 * Security/quality: Temporary folders and test configuration folders only;
 *   no network (time-stamps are off).
 */
import './ownhome.ts';
import assert from 'node:assert/strict';
import { cp, mkdir, mkdtemp, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { caseDevice, guardPlainCase, initCase, plainPinId, removeOrNote } from '../../src/case.ts';
import { readAnyCase } from '../../src/caseops.ts';
import { pinAt, pinFile, readPin, type Pin, writePin } from '../../src/casesign.ts';
import { createDevice, deviceFingerprint, setActiveDevice } from '../../src/device.ts';
import { guardOcflCase, initOcflCase, ocflDevice, ocflRemoveOrNote } from '../../src/ocflcase.ts';
import { run } from '../../src/run.ts';
import { encryptWith, exchange, PP, useOwnTemp } from './encryptswap.ts';

const SP = 'signatur-passwort-456';
const DP = 'geraete-passwort-123';
const LAYOUTS = {
  folder: { init: initCase, note: removeOrNote, device: caseDevice, guard: guardPlainCase },
  ocfl: { init: initOcflCase, note: ocflRemoveOrNote, device: ocflDevice, guard: guardOcflCase },
} as const;

/**
 * What: Defines the tests for one layout.
 * Why: The rules are the same in both, so the tests are, too.
 * Security/quality: One signed case, copied for each state it is needed in.
 */
export function encryptPinTests(layout: 'folder' | 'ocfl'): void {
  const { init, note, device, guard } = LAYOUTS[layout];
  let root = '';
  let d = '';
  let longer = '';
  let caseId = '';
  let fingerprint = '';
  let lines: readonly string[] = [];
  let longerLines: readonly string[] = [];
  let n = 0;
  const restoreTemp = useOwnTemp();
  before(async () => {
    root = await mkdtemp(join(tmpdir(), 'ptp-encpin-'));
    d = join(root, 'case');
    const made = await init(d, { signingPassphrase: SP, env: { PRINT_TO_PDF_CONFIG_DIR: join(root, 'maker') } });
    [caseId, fingerprint] = [made.caseId, made.fingerprint as string];
    // The same case with one more line that no key holder wrote.
    longer = join(root, 'longer');
    await cp(d, longer, { recursive: true });
    await note(longer, 'note', { note: 'one more line' });
    [lines, longerLines] = [(await readAnyCase(d)).lines, (await readAnyCase(longer)).lines];
  });
  after(async () => {
    if (root !== '') await rm(root, { recursive: true, force: true });
    await restoreTemp();
  });
  const exists = (path: string): Promise<boolean> => stat(path).then(() => true, () => false);
  const cfg = (name: string): NodeJS.ProcessEnv => ({ PRINT_TO_PDF_CONFIG_DIR: join(root, `cfg-${name}`), PP, DP, SHORT: 'short' });
  const pinOf = async (env: NodeJS.ProcessEnv): Promise<Pin | undefined> => (await readPin(plainPinId(caseId), [], env)).pin;
  const stored = (env: NodeJS.ProcessEnv): Promise<string> => readFile(pinFile(env), 'utf8').catch(() => 'no file');
  const target = (): string => join(root, `locked-${n += 1}`);
  const wrong = (): string => fingerprint.replace(/.$/u, (c) => (c === 'a' ? 'b' : 'a'));

  describe(`what "case encrypt" remembers (${layout})`, () => {
    it('is nothing when the run was refused, whatever the reason', async () => {
      // A device that knows the case, and one that never saw it.
      const known = cfg('known');
      await writePin(plainPinId(caseId), [d], pinAt(fingerprint, lines, true), known);
      for (const env of [known, cfg('fresh')]) {
        const pins = await stored(env);
        const refused = async (what: string, to: string, why: RegExp, at: Parameters<typeof encryptWith>[3] = {}, extra: string[] = []): Promise<void> => {
          const r = await encryptWith(d, to, env, at, extra);
          assert.notEqual(r.code, 0, what);
          assert.match(r.text, why, what);
          assert.equal(await exists(to), false, `${what}: nothing was encrypted`);
          assert.equal(await stored(env), pins, `${what}: nothing was remembered`);
        };
        // The longer state is in place each time, and is the one compared.
        await exchange(d, longer);
        for (const point of ['encrypt-copied', 'encrypt-checked', 'encrypt-written']) {
          await refused(point, target(), /changed while/u, { [point]: () => exchange(d, longer) });
          await exchange(d, longer);
        }
        await refused('stopped while locking', target(), /stop/u, { 'encrypt-locking': () => Promise.reject(new Error('stop')) });
        await refused('a passphrase that is too short', target(), /passphrase is too short/u, {}, ['--passphrase', 'env:SHORT']);
        await refused('a passphrase that is not there', target(), /NOWHERE/u, {}, ['--passphrase', 'env:NOWHERE']);
        // Windows says "not there" of a path below a file, so there the
        // target is found to lie in the case before anyone tries to make it.
        await refused('a target below a file of the case', join(d, 'case.json', 'locked'), /ENOTDIR|EEXIST|ENOENT|must not lie in the old one/u);
        // Outside the case no system has another reason than the file itself;
        // only its code differs (ENOTDIR, on Windows ENOENT).
        await writeFile(join(root, 'file'), 'x');
        await refused('a target below a file outside the case', join(root, 'file', 'locked'), /The encrypted case could not be put in place .*[\\/]file[\\/]locked \((?:ENOTDIR|ENOENT)\)/u);
        // Something in the case that its check does not accept.
        const bad = layout === 'ocfl' ? join(d, 'ocfl', 'stray.txt') : join(d, 'case-log', '2.tsr');
        await mkdir(join(bad, '..'), { recursive: true });
        await writeFile(bad, 'x');
        await refused('a case that is not intact', target(), /not intact|not match|invalid/u);
        await rm(bad);
        await exchange(d, longer);
        // The real case is still the known one: checked and encrypted.
        const text: string[] = [];
        const io = { out: () => undefined, err: (t: string) => void text.push(t) };
        assert.equal(await run(['case', 'check', d, '--lang', 'en', '--no-trusted-list'], env, io), 0, text.join('\n'));
        const r = await encryptWith(d, target(), env, { 'encrypt-locking': async () => assert.equal(await stored(env), pins, 'not before it is done') });
        assert.equal(r.code, 0, r.text);
        assert.deepEqual(await pinOf(env), pinAt(fingerprint, lines, env === known));
      }
      // Done with the longer state: that is the one remembered now.
      const r = await encryptWith(longer, target(), known, {});
      assert.equal(r.code, 0, r.text);
      assert.deepEqual(await pinOf(known), pinAt(fingerprint, longerLines, true));
    });

    it('is the state under the given fingerprint, as verified', async () => {
      // A device that never saw the case, and one that remembered another
      // key and is told to replace it.
      const replacing = cfg('replacing');
      await writePin(plainPinId(caseId), [], pinAt(wrong(), lines, true), replacing);
      for (const [env, extra] of [[cfg('given'), []], [replacing, ['--replace-pin']]] as const) {
        const r = await encryptWith(d, target(), env, {}, ['--case-fingerprint', fingerprint, ...extra]);
        assert.equal(r.code, 0, r.text);
        assert.deepEqual(await pinOf(env), pinAt(fingerprint, lines, true), extra.join(' '));
      }
    });

    it('is remembered as well when the device signs, registered in the case or not', async () => {
      const env = cfg('signing');
      const record = await createDevice(DP, env);
      const registered = join(root, 'registered');
      await cp(d, registered, { recursive: true });
      await device(registered, 'add', { passphrase: SP, record, confirm: deviceFingerprint(record), env: cfg('key-holder') });
      const withDevice = (await readAnyCase(registered)).lines;
      assert.equal(withDevice.length, lines.length + 1);
      try {
        for (const [dir, seen, extra] of [[d, lines, []], [registered, withDevice, ['--case-fingerprint', fingerprint]]] as const) {
          const r = await encryptWith(dir, target(), env, {}, ['--device-passphrase', 'env:DP', ...extra]);
          assert.equal(r.code, 0, r.text);
          assert.deepEqual(await pinOf(env), pinAt(fingerprint, seen, dir === registered));
        }
      } finally {
        // The run leaves the unlocked device in place for this process.
        setActiveDevice(undefined);
      }
    });

    it('never takes the place of a later state another run remembered meanwhile', async () => {
      const later = pinAt(fingerprint, longerLines, true);
      const plain = cfg('later');
      const replacing = cfg('later-replacing');
      await writePin(plainPinId(caseId), [], pinAt(wrong(), lines, true), replacing);
      for (const [env, extra] of [[plain, []], [replacing, ['--case-fingerprint', fingerprint, '--replace-pin']]] as const) {
        const r = await encryptWith(d, target(), env, { 'encrypt-locking': () => writePin(plainPinId(caseId), [], later, env, true) }, [...extra]);
        assert.equal(r.code, 0, r.text);
        assert.deepEqual(await pinOf(env), later);
      }
    });

    it('is said to be missing when it cannot be stored; the encrypted case is done', async () => {
      const env = cfg('gone');
      const folder = env['PRINT_TO_PDF_CONFIG_DIR'] as string;
      const lose = async (): Promise<void> => {
        await rename(folder, `${folder}-away`).catch(() => undefined);
        await writeFile(folder, '');
      };
      for (const [lang, says] of [['en', /The encrypted case is done, but this device could not remember the state of the unencrypted case/u], ['de', /Die verschlüsselte Akte ist fertig, aber dieses Gerät konnte sich den Stand der unverschlüsselten Akte nicht merken/u]] as const) {
        const to = target();
        const r = await encryptWith(d, to, env, { 'encrypt-locking': lose }, [], lang);
        assert.equal(r.code, 0, r.text);
        assert.match(r.text, says);
        assert.equal(await exists(join(to, 'case.json')), true);
        await rm(folder);
      }
    });

    it('names the file with the remembered states when that is damaged', async () => {
      const env = cfg('damaged');
      await mkdir(env['PRINT_TO_PDF_CONFIG_DIR'] as string);
      await writeFile(pinFile(env), '{');
      const to = target();
      const r = await encryptWith(d, to, env, {});
      assert.notEqual(r.code, 0);
      assert.ok(r.text.includes(`The file with the stored fingerprints is damaged: ${pinFile(env)}.`), r.text);
      assert.equal(await exists(to), false);
      assert.equal(await stored(env), '{');
    });
  });

  describe(`what the check before writing into a case remembers (${layout})`, () => {
    it('is the state found, at once, and an older copy is refused then', async () => {
      const env = cfg('writing');
      assert.deepEqual(await guard(longer, { env }), {});
      assert.deepEqual(await pinOf(env), pinAt(fingerprint, longerLines, false));
      await assert.rejects(guard(d, { env }), /rolled back or replaced/u);
    });
  });

  describe(`the key of a signed case without a device register (${layout})`, () => {
    it('must be the given one and the remembered one', async () => {
      const other = cfg('other-key');
      await writePin(plainPinId(caseId), [], pinAt(wrong(), lines, true), other);
      const attempts: [string, NodeJS.ProcessEnv, string[], RegExp][] = [
        ['a wrong fingerprint', cfg('none'), ['--case-fingerprint', wrong()], /, expected /u],
        ['an empty fingerprint', cfg('none'), ['--case-fingerprint', ''], /, expected /u],
        ['another remembered key', other, [], /, pinned /u],
        ['another remembered key and the right fingerprint', other, ['--case-fingerprint', fingerprint], /, pinned /u],
      ];
      for (const [what, env, extra, why] of attempts) {
        const to = target();
        const r = await encryptWith(d, to, env, {}, extra);
        assert.notEqual(r.code, 0, what);
        assert.match(r.text, why, what);
        assert.equal(await exists(to), false, `${what}: nothing was encrypted`);
      }
    });

    it('must be there when a fingerprint is given', async () => {
      const plain = join(root, 'never-signed');
      await init(plain, {});
      const to = target();
      const r = await encryptWith(plain, to, cfg('none'), {}, ['--case-fingerprint', fingerprint]);
      assert.notEqual(r.code, 0);
      assert.match(r.text, /a case fingerprint was given, but the case has no signing key/u);
      assert.equal(await exists(to), false, 'nothing was encrypted');
    });
  });
}
