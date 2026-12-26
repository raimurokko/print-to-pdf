/**
 * What: Helpers for the tests that change a case while "case encrypt" runs:
 *   a temporary folder of their own, a run with an action at chosen steps,
 *   and the exchange of two folders.
 * Why: Shared by the tests with and without a signed case. Every run also
 *   checks that no private plain copy is left behind.
 * Security/quality: Test helpers only; the steps are reached through a hook
 *   the command line cannot reach.
 */
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { readdir, rename, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readCase } from '../../src/case.ts';
import type { CreateFile } from '../../src/casecopy.ts';
import { openCase } from '../../src/casecrypt.ts';
import { run } from '../../src/run.ts';

export const PP = 'burst swarm slender curve ability various';
const NAMES = ['TMPDIR', 'TMP', 'TEMP'] as const;
let temp = '';

/** Sets a temporary folder only this test file uses; returns the way back. */
export function useOwnTemp(): () => Promise<void> {
  const saved = NAMES.map((n) => process.env[n]);
  temp = mkdtempSync(join(tmpdir(), 'ptp-owntmp-'));
  for (const n of NAMES) process.env[n] = temp;
  return async () => {
    for (const [i, n] of NAMES.entries()) {
      if (saved[i] === undefined) delete process.env[n];
      else process.env[n] = saved[i];
    }
    await rm(temp, { recursive: true, force: true });
  };
}

/** The private working folders of "case encrypt" that exist right now. */
async function working(): Promise<string[]> {
  return (await readdir(temp)).filter((n) => n.startsWith('ptp-case-'));
}

/** Runs "case encrypt" with an action at chosen steps; each gets the path of the private copy. No device signs unless its passphrase is given in "extra". "copyCreate" makes the files of that copy. */
export async function encryptWith(dir: string, target: string, env: NodeJS.ProcessEnv, at: Partial<Record<string, (copy: string) => Promise<unknown>>>, extra: string[] = [], lang = 'en', copyCreate?: CreateFile): Promise<{ code: number; text: string; reached: string[] }> {
  const err: string[] = [];
  const reached: string[] = [];
  const device = extra.includes('--device-passphrase') ? [] : ['--no-device'];
  const code = await run(['case', 'encrypt', dir, target, '--passphrase', 'env:PP', ...extra, '--lang', lang, '--no-timestamp', ...device], env, { out: () => undefined, err: (t) => err.push(t) }, {
    pause: async (point) => {
      reached.push(point);
      const found = await working();
      assert.equal(found.length, 1, 'one private working folder');
      await at[point]?.(join(temp, found[0] as string, 'copy'));
    },
    ...(copyCreate === undefined ? {} : { copyCreate }),
  }).catch((error: unknown) => {
    err.push(String(error));
    return 99;
  });
  assert.deepEqual(await working(), [], 'no plain copy is left');
  return { code, text: err.join('\n'), reached };
}

/** Puts one folder in the place of another, and that one in its place. */
export async function exchange(a: string, b: string): Promise<void> {
  await rename(a, `${a}.x`);
  await rename(b, a);
  await rename(`${a}.x`, b);
}

/** The case log of an encrypted case, read by opening it. */
export async function openedLines(locked: string, target: string): Promise<readonly string[]> {
  await openCase(locked, target, { passphrase: PP });
  return (await readCase(target)).lines;
}
