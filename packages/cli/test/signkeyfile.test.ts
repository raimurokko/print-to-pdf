/**
 * What: Tests what is said about the file with the locked signing key when it
 *   is missing or can be seen to be damaged without the passphrase: a remark
 *   of the check, never an error; and "damaged" instead of "wrong passphrase"
 *   when it is needed. In both layouts.
 * Why: The case itself is unchanged then, but nobody can sign it any more.
 *   Whoever learns that early can still get the file from a backup.
 * Security/quality: Temporary folders and settings folders only; no network.
 */
import './support/ownhome.ts';
import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, readFileSync, renameSync, rmSync, symlinkSync } from 'node:fs';
import { generateIdentity, identityToRecipient, Encrypter } from 'age-encryption';
import { changed, contents, KEY_FILE, keyFile, LAYOUTS, newKey, newPath, NO_LINKS, NO_LOCKING, ocflCase, OTHER_SP, plainSign, reasonOf, refused, removeAll, SP, TestCase, withField } from './support/signing.ts';

const { createDevice, deviceFingerprint } = await import('../src/device.ts');
const { caseDevice } = await import('../src/case.ts');

after(removeAll);

type State = 'missing' | 'damaged' | 'unreadable' | undefined;

/**
 * What: Asks the tool about the key file; fails this test alone if the tool
 *   cannot tell yet.
 * Why: A version without this function must fail one test after the other,
 *   not the whole file.
 * Security/quality: No passphrase is given: the answer must not need one.
 */
async function stateOf(c: TestCase): Promise<State> {
  const ask = (plainSign as unknown as { signingKeyFileState?: (dir: string, caseId: string) => Promise<State> }).signingKeyFileState;
  assert.ok(ask !== undefined, 'the tool can tell the state of the key file');
  return ask(c.dir, (await c.state()).caseId);
}

const bytesOf = (c: TestCase): Uint8Array => new Uint8Array(readFileSync(c.path(KEY_FILE)));
const text = (bytes: Uint8Array): string => Buffer.from(bytes).toString('latin1');
const bytes = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'latin1'));

/**
 * What: A file of the right length whose key is locked to a public key, not
 *   to a passphrase.
 * Why: Such a file is whole for the library, but no signing passphrase will
 *   ever open it.
 * Security/quality: The key it is locked to is thrown away at once.
 */
async function lockedToKey(c: TestCase): Promise<Uint8Array> {
  const { caseId } = await c.state();
  const key = newKey(caseId);
  const e = new Encrypter();
  e.addRecipient(await identityToRecipient(await generateIdentity()));
  return e.encrypt(new TextEncoder().encode(JSON.stringify({ schema: 'print-to-pdf/plain-case-signing-key', schemaVersion: 1, caseId, publicKey: key.signing.publicKey, secretKey: key.secretKey })));
}

/** Ways to damage the file that show without the passphrase. */
const DAMAGE: ReadonlyArray<readonly [name: string, change: (c: TestCase) => Uint8Array | Promise<Uint8Array>]> = [
  ['is empty', () => new Uint8Array()],
  ['ends within the header', (c) => bytesOf(c).subarray(0, 40)],
  ['ends right after the header', (c) => bytesOf(c).subarray(0, text(bytesOf(c)).indexOf('\n--- ') + 5 + 43 + 1)],
  ['has lost its last byte', (c) => bytesOf(c).subarray(0, -1)],
  ['has one byte too many', (c) => Uint8Array.of(...bytesOf(c), 0)],
  ['begins with another first line', (c) => bytes(text(bytesOf(c)).replace('age-encryption.org/v1', 'age-encryption.org/v9'))],
  ['has a check line that is too short', (c) => bytes(text(bytesOf(c)).replace(/\n--- .{4}/u, '\n--- '))],
  ['has no entry for a passphrase', (c) => bytes(text(bytesOf(c)).replace(/-> scrypt [^\n]*\n[^\n]*\n/u, ''))],
  ['has two entries for a passphrase', (c) => bytes(text(bytesOf(c)).replace(/(-> scrypt [^\n]*\n[^\n]*\n)/u, '$1$1'))],
  ['is locked to a key, not to a passphrase', lockedToKey],
  ['holds something else', () => new TextEncoder().encode('{"not":"a key"}\n')],
];

for (const layout of LAYOUTS) {
  /**
   * What: Shows that the check makes a remark about the file, and that the
   *   case still counts as unchanged.
   * Why: A lost key file is no change of the evidence and must not look
   *   like one.
   * Security/quality: Also asks the guard, so captures and custody lines
   *   are not refused for it.
   */
  const remarks = async (c: TestCase, states: readonly State[], why: string): Promise<void> => {
    const state = await stateOf(c);
    assert.ok(states.includes(state), `${why}: ${String(state)}`);
    const found = await c.check();
    assert.equal(found.signingKeyFile, state, `${why}: the check says the same`);
    assert.deepEqual([found.ok, found.signatures?.problems], [true, []], `${why}: it is no error`);
    assert.equal((await c.cli('case', 'check', c.dir)).code, 0, why);
    await c.guard();
  };

  /**
   * What: Shows that signing and registering a device name the file as
   *   damaged and write nothing.
   * Why: With "wrong passphrase" a user would go on trying for nothing.
   * Security/quality: Nothing may be written, neither into the case nor
   *   into the settings.
   */
  const cannotSign = async (c: TestCase, why: string): Promise<void> => {
    const record = await createDevice('geraete-passwort-123', { PRINT_TO_PDF_CONFIG_DIR: newPath('device') });
    const device = (layout === 'ocfl' ? ocflCase.ocflDevice : caseDevice) as typeof caseDevice;
    assert.equal(reasonOf(await refused(c, () => c.sign(), `${why}: case sign`)), 'damaged', why);
    assert.equal(reasonOf(await refused(c, () => device(c.dir, 'add', { passphrase: SP, record, confirm: deviceFingerprint(record), env: c.env }), `${why}: case device`)), 'damaged', why);
  };

  describe(`the file with the signing key (${layout})`, () => {
    it('is missing: a remark, no error', async () => {
      const c = await TestCase.make(layout, { signed: true });
      rmSync(c.path(KEY_FILE));
      await remarks(c, ['missing'], 'missing');
      await cannotSign(c, 'missing');
      rmSync(c.path('casekey'), { recursive: true });
      await remarks(c, ['missing'], 'missing with its folder');
    });

    for (const [name, change] of DAMAGE) {
      it(`${name}: a remark, no error, and signing says "damaged"`, async () => {
        const c = await TestCase.make(layout, { signed: true });
        const before = bytesOf(c);
        c.putKeyFile(await change(c));
        assert.notDeepEqual(bytesOf(c), before, 'the file is another one now');
        await remarks(c, ['damaged'], name);
        await cannotSign(c, name);
      });
    }

    it('is a folder: a remark, no error, and signing says "damaged"', async () => {
      const c = await TestCase.make(layout, { signed: true });
      rmSync(c.path(KEY_FILE));
      mkdirSync(c.path(KEY_FILE));
      await remarks(c, ['damaged', 'unreadable'], 'a folder');
      await cannotSign(c, 'a folder');
    });

    it('is a link, also to a whole key file: a remark, no error, and signing says "damaged"', { skip: NO_LINKS }, async () => {
      const c = await TestCase.make(layout, { signed: true });
      const elsewhere = newPath('elsewhere.age');
      renameSync(c.path(KEY_FILE), elsewhere);
      symlinkSync(elsewhere, c.path(KEY_FILE));
      await remarks(c, ['damaged', 'unreadable'], 'a link');
      await cannotSign(c, 'a link');
      rmSync(elsewhere);
      await remarks(c, ['missing', 'damaged', 'unreadable'], 'a link to nothing');
    });

    it('cannot be read: a remark of its own, no error', { skip: NO_LOCKING }, async () => {
      const c = await TestCase.make(layout, { signed: true });
      chmodSync(c.path(KEY_FILE), 0o000);
      try {
        await remarks(c, ['unreadable'], 'no right to read');
      } finally {
        chmodSync(c.path(KEY_FILE), 0o600);
      }
    });

    it('is missing or damaged: "case encrypt" still works', async () => {
      for (const damage of [undefined, new Uint8Array()]) {
        const c = await TestCase.make(layout, { signed: true });
        if (damage === undefined) rmSync(c.path(KEY_FILE));
        else c.putKeyFile(damage);
        const r = await c.cli('case', 'encrypt', c.dir, newPath('locked'), '--passphrase', 'env:PP');
        assert.equal(r.code, 0, r.text);
      }
    });

    it('is whole: no remark after "case init" or "case sign", and none in a case without a key', async () => {
      for (const signed of [true, false]) {
        const c = await TestCase.make(layout, { signed });
        assert.equal((await c.check()).signingKeyFile, undefined, 'without a key there is nothing to say');
        if (!signed) await c.sign();
        assert.equal((await c.check()).signingKeyFile, undefined);
      }
    });

    it('is whole: the tool finds nothing wrong with it when asked directly', async () => {
      const c = await TestCase.make(layout, { signed: true });
      assert.equal(await stateOf(c), undefined);
    });

    it('has one changed byte in its data: no remark, a known limit; signing fails and writes nothing', async () => {
      const c = await TestCase.make(layout, { signed: true });
      const data = bytesOf(c);
      data[data.length - 20] = (data[data.length - 20] as number) ^ 1;
      c.putKeyFile(data);
      assert.deepEqual([(await c.check()).ok, (await c.check()).signingKeyFile], [true, undefined]);
      assert.equal(reasonOf(await refused(c, () => c.sign(), 'a changed byte')), 'wrong-passphrase');
    });

    it('is whole and the passphrase is wrong: that is what signing says', async () => {
      const c = await TestCase.make(layout, { signed: true });
      const before = contents(c.dir);
      assert.equal(reasonOf(await refused(c, () => c.sign({ passphrase: OTHER_SP }), 'a wrong passphrase')), 'wrong-passphrase');
      assert.deepEqual(changed(before, contents(c.dir)), []);
    });

    it('is not looked at while case.json names no valid key', async () => {
      const c = await TestCase.make(layout, { signed: true });
      rmSync(c.path(KEY_FILE));
      c.json = bytes(text(c.json).replace(/"alg": "[^"]*"/u, '"alg": "none"'));
      const found = await c.check();
      assert.deepEqual([found.ok, found.signingKeyFile], [false, undefined]);
    });
  });
}

describe('the file with the signing key of a case that was moved or opened', () => {
  it('is whole after "case migrate": no remark', async () => {
    const c = await TestCase.make('folder', { signed: true });
    const moved = new TestCase('ocfl');
    const r = await c.cli('case', 'migrate', c.dir, moved.dir, '--signing-passphrase', 'env:SP');
    assert.equal(r.code, 0, r.text);
    assert.deepEqual([(await moved.check()).ok, (await moved.check()).signingKeyFile], [true, undefined]);
  });

  it('is not expected in a copy made by "case open": no remark', async () => {
    const c = await TestCase.make('ocfl', { signed: true });
    const target = newPath('locked');
    assert.equal((await c.cli('case', 'encrypt', c.dir, target, '--passphrase', 'env:PP')).code, 0);
    const opened = new TestCase('ocfl');
    assert.equal((await opened.cli('case', 'open', target, opened.dir, '--passphrase', 'env:PP')).code, 0);
    assert.deepEqual([(await opened.check()).ok, (await opened.check()).signingKeyFile], [true, undefined]);
  });
});

/** Kept in one place, so the form the tests write is the form the tool reads. */
describe('the key file these tests write', () => {
  it('is one the tool opens', async () => {
    const c = await TestCase.make('ocfl');
    const key = newKey((await c.state()).caseId);
    c.putKeyFile(await keyFile(key));
    c.json = withField(c.json, key);
    assert.equal(await plainSign.openPlainSigningKey(c.dir, key.caseId, c.json, SP), key.secretKey);
  });
});
