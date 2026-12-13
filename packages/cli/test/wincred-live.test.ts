/**
 * What: Live test of reading a secret from the Windows Credential Manager.
 * Why: The unit tests only simulate PowerShell; this proves the real path
 *   on a Windows computer, including names with spaces and quotes.
 * Security/quality: Runs only on Windows with PTP_WINCRED_LIVE=1. It
 *   creates a throw-away entry with a random value via cmdkey, reads it
 *   back and deletes it again in every case.
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { describe, it } from 'node:test';
import { readSecret } from '../src/secrets.ts';

describe('Windows Credential Manager (live)', { skip: process.platform !== 'win32' || process.env['PTP_WINCRED_LIVE'] !== '1' }, () => {
  it('reads user and secret of a generic entry', async () => {
    const name = `print-to-pdf test "${randomBytes(4).toString('hex')}"`;
    const secret = `S-${randomBytes(12).toString('hex')}`;
    execFileSync('cmdkey', [`/generic:${name}`, '/user:ci-user', `/pass:${secret}`], { stdio: 'ignore' });
    try {
      assert.deepEqual(await readSecret({ source: 'wincred', name }, process.env), { value: secret, account: 'ci-user' });
      await assert.rejects(readSecret({ source: 'wincred', name: `${name}-missing` }, process.env), /wincred:/u);
    } finally {
      execFileSync('cmdkey', [`/delete:${name}`], { stdio: 'ignore' });
    }
  });
});
