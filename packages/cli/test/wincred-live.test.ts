/**
 * What: Live test of reading a secret from the Windows Credential Manager.
 * Why: The unit tests only simulate PowerShell; this proves the real path
 *   on a Windows computer, for a plain name and for a name with PowerShell
 *   syntax in it.
 * Security/quality: Runs only on Windows with PTP_WINCRED_LIVE=1. It
 *   creates throw-away entries with random values via cmdkey, reads them
 *   back and deletes them again in every case. On failure it shows the exit
 *   code and error output of PowerShell (the values are random test data).
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { describe, it } from 'node:test';
import { readSecret, SecretError, type ProgramRunner } from '../src/secrets.ts';
import { execFile } from 'node:child_process';

const live = process.platform === 'win32' && process.env['PTP_WINCRED_LIVE'] === '1';

/** Runs a program like the tool does, but keeps the details for the message. */
function recordingRunner(seen: string[]): ProgramRunner {
  return (command, args, env) =>
    new Promise((resolve) => {
      execFile(command, [...args], { timeout: 120_000, windowsHide: true, ...(env === undefined ? {} : { env }) }, (error, stdout, stderr) => {
        const code = error === null ? 0 : typeof (error as { code?: unknown }).code === 'number' ? (error as { code: number }).code : -1;
        seen.push(`exit ${code}; stderr: ${String(stderr).slice(0, 2000)}; stdout length ${String(stdout).length}`);
        resolve({ code, stdout: String(stdout), stderr: String(stderr) });
      });
    });
}

/** Creates an entry, reads it back and deletes it (test helper). */
async function roundTrip(name: string): Promise<void> {
  const secret = `S-${randomBytes(12).toString('hex')}`;
  execFileSync('cmdkey', [`/generic:${name}`, '/user:ci-user', `/pass:${secret}`], { stdio: 'ignore' });
  const seen: string[] = [];
  try {
    const listed = execFileSync('cmdkey', [`/list:${name}`], { encoding: 'utf8' });
    seen.push(`cmdkey /list: ${listed.replace(/\s+/gu, ' ').slice(0, 300)}`);
    let value;
    try {
      value = await readSecret({ source: 'wincred', name }, process.env, recordingRunner(seen), 'win32');
    } catch (error) {
      const reason = error instanceof SecretError ? error.reason : String(error);
      assert.fail(`readSecret failed (${reason}) for ${JSON.stringify(name)}:\n${seen.join('\n')}`);
    }
    assert.deepEqual(value, { value: secret, account: 'ci-user' }, seen.join('\n'));
  } finally {
    execFileSync('cmdkey', [`/delete:${name}`], { stdio: 'ignore' });
  }
}

describe('Windows Credential Manager (live)', { skip: !live }, () => {
  it('reads user and secret of an entry with a plain name', async () => {
    await roundTrip(`print-to-pdf-test-${randomBytes(4).toString('hex')}`);
  });

  // cmdkey refuses names with spaces or double quotes, so the name below
  // has none; it still holds what PowerShell would expand or run if it were
  // put into the script text ($env:, a semicolon, single quotes), so reading
  // it back unchanged shows the name reaches PowerShell as data only.
  it('reads an entry whose name has PowerShell syntax in it', async () => {
    await roundTrip(`print-to-pdf-test-$env:PATH;'x'-${randomBytes(4).toString('hex')}`);
  });

  it('reports a missing entry as not found', async () => {
    await assert.rejects(readSecret({ source: 'wincred', name: `print-to-pdf-missing-${randomBytes(4).toString('hex')}` }, process.env), (e: unknown) => e instanceof SecretError && e.reason === 'not-found');
  });
});
