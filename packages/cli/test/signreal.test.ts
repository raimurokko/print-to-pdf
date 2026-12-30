/**
 * What: One run each of the tests on missing signatures, on finishing a key
 *   and on the key file with the real libraries: real signing and the real
 *   work per passphrase.
 * Why: The other tests use fast ones. If those hid something, it shows here.
 * Security/quality: Temporary folders and settings folders only; no network.
 */
import './support/ownhome.ts';
import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, rmSync } from 'node:fs';

// Set before the helpers load the tool.
process.env['PTP_TEST_REAL_SIGNING'] = '1';
const { failure, KEY_FILE, plainSign, reasonOf, refused, removeAll, TestCase } = await import('./support/signing.ts');

after(removeAll);

describe('with the real signature and the real work per passphrase', { concurrency: 3 }, () => {
  it('a signed case is whole, and an error once its statement and its key are taken out', async () => {
    const c = await TestCase.make('folder', { signed: true });
    assert.equal((await c.check()).ok, true);
    rmSync(c.path('signatures'), { recursive: true });
    assert.equal((await c.check()).signatures?.finding, 'no-statement');
    c.dropField();
    assert.equal((await c.check()).signatures?.finding, 'key-without-field');
    assert.equal(reasonOf(await refused(c, () => c.guard(), 'writing')), 'broken');
  });

  it('a key whose making failed after the statement was stored is finished by "case sign"', async () => {
    const c = await TestCase.make('ocfl');
    const error = await failure(c.sign({ hooks: { pause: (at) => (at === 'sign-statement-stored' ? Promise.reject(new Error('injected')) : Promise.resolve()) } }), 'the first run');
    assert.equal(reasonOf(error), 'finish-later');
    assert.equal((await c.sign()).finished, true);
    assert.equal((await c.check()).ok, true);
  });

  it('the key file of a signed case has the form and the length the check expects', async () => {
    const c = await TestCase.make('ocfl', { signed: true });
    assert.match(readFileSync(c.path(KEY_FILE), 'latin1'), /^age-encryption\.org\/v1\n-> scrypt \S+ 18\n/u, 'made with the usual work');
    const ask = (plainSign as unknown as { signingKeyFileState?: (dir: string, caseId: string) => Promise<string | undefined> }).signingKeyFileState;
    assert.ok(ask !== undefined, 'the tool can tell the state of the key file');
    assert.equal(await ask(c.dir, (await c.state()).caseId), undefined);
    c.putKeyFile(new Uint8Array(readFileSync(c.path(KEY_FILE))).subarray(0, -1));
    assert.equal(await ask(c.dir, (await c.state()).caseId), 'damaged');
  });
});
