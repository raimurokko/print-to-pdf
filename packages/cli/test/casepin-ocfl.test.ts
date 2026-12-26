/**
 * What: Runs the tests of the remembered state for OCFL storage, and those
 *   of the command line, which writes only there.
 * Why: See support/casepin.ts.
 * Security/quality: Temporary folders only; no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { chmod, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { deviceFingerprint } from '../src/device.ts';
import { initOcflCase } from '../src/ocflcase.ts';
import { casePinTests, cli, env, pinOf, record, root, SP } from './support/casepin.ts';

casePinTests('ocfl');

describe('the command line', () => {
  it('uses the configuration it was given for "case device" and "case sign"', async () => {
    const d = join(root, 'by-command');
    const made = await initOcflCase(d, { signingPassphrase: SP, env });
    const file = join(root, 'by-command-device.json');
    await writeFile(file, JSON.stringify(record));
    assert.equal((await cli(['case', 'device', d, 'add', file, '--confirm', deviceFingerprint(record), '--signing-passphrase', 'env:SP'])).code, 0);
    assert.equal((await pinOf(made.caseId))?.seq, 2);
    assert.equal((await cli(['case', 'device', d, 'revoke', record.deviceId, '--reason', 'lost', '--signing-passphrase', 'env:SP'])).code, 0);
    assert.equal((await pinOf(made.caseId))?.seq, 3);
    assert.equal((await cli(['case', 'note', d, '--note', 'a'])).code, 0);
    assert.equal((await cli(['case', 'sign', d, '--signing-passphrase', 'env:SP'])).code, 0);
    assert.equal((await pinOf(made.caseId))?.seq, 4);
  });

  it('warns when "case device" cannot store the new state', { skip: process.platform === 'win32' ? 'needs POSIX folder rights' : process.getuid?.() === 0 ? 'root ignores folder rights' : false }, async () => {
    const cfg = join(root, 'read-only-cfg');
    const d = join(root, 'read-only-case');
    await initOcflCase(d, { signingPassphrase: SP, env: { PRINT_TO_PDF_CONFIG_DIR: cfg } });
    const file = join(root, 'read-only-device.json');
    await writeFile(file, JSON.stringify(record));
    await chmod(cfg, 0o500);
    try {
      const added = await cli(['case', 'device', d, 'add', file, '--confirm', deviceFingerprint(record), '--signing-passphrase', 'env:SP'], { PRINT_TO_PDF_CONFIG_DIR: cfg });
      assert.equal(added.code, 0, added.text);
      assert.match(added.text, /could not remember the new state/u);
      const revoked = await cli(['case', 'device', d, 'revoke', record.deviceId, '--reason', 'lost', '--signing-passphrase', 'env:SP'], { PRINT_TO_PDF_CONFIG_DIR: cfg }, 'de');
      assert.equal(revoked.code, 0, revoked.text);
      assert.match(revoked.text, /konnte den neuen Stand nicht merken/u);
    } finally {
      await chmod(cfg, 0o700);
    }
  });
});
