/**
 * What: Tests a device key on the real write paths of cases stored in
 *   OCFL: several signed lines in one object, moving an older case with
 *   device lines, opening an encrypted case made from one, and a forged
 *   key-holder line that must stop encryption.
 * Why: A device's record lies next to every line it signs; writing it again
 *   must not block the case, and a move or an opening must never leave a
 *   half-written case behind.
 * Security/quality: Runs the command line as a user would; temporary
 *   folders only; the device key is made with a test passphrase.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { nextCaseLine } from '@print-to-pdf/core';
import { initCase, removeOrNote } from '../src/case.ts';
import { checkAnyCase } from '../src/caseops.ts';
import { setActiveDevice, unlockDevice } from '../src/device.ts';
import { readOcflCase } from '../src/ocflcase.ts';
import { run } from '../src/run.ts';

let root = '';
const DP = 'geraete-passwort-123';
const SP = 'signatur-passwort-456';
const PP = 'burst swarm slender curve ability various';
let env: NodeJS.ProcessEnv = {};
const dev = ['--device-passphrase', 'env:DP'];

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-ocfldev-'));
  env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg'), DP, SP, PP };
});
after(async () => {
  setActiveDevice(undefined);
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** Runs the command line and returns its exit code and error text (test helper). */
async function cli(args: string[]): Promise<{ code: number; text: string }> {
  const err: string[] = [];
  const code = await run([...args, '--lang', 'en'], env, { out: () => undefined, err: (t) => err.push(t) });
  return { code, text: err.join('\n') };
}

describe('device key on cases stored in OCFL', () => {
  it('signs several lines of one object without blocking the case', async () => {
    assert.equal((await cli(['device', 'init', ...dev])).code, 0);
    const d = join(root, 'signed');
    assert.equal((await cli(['case', 'init', d, '--signing-passphrase', 'env:SP', '--no-timestamp', ...dev])).code, 0);
    for (const note of ['a', 'b']) {
      const r = await cli(['case', 'note', d, '--note', note, '--no-timestamp', ...dev]);
      assert.equal(r.code, 0, r.text);
    }
    const check = await checkAnyCase(d);
    assert.equal(check.ok, true, JSON.stringify(check));
    assert.equal(check.devices?.signedLines, 3);
  });

  it('refuses to encrypt a case with a forged key-holder line', async () => {
    const d = join(root, 'forged');
    assert.equal((await cli(['case', 'init', d, '--signing-passphrase', 'env:SP', '--no-timestamp', '--no-device'])).code, 0);
    const state = await readOcflCase(d);
    const key = await unlockDevice(DP, env);
    // A device registration nobody with the signing key confirmed.
    const next = await nextCaseLine(state.lines[state.lines.length - 1], state.members, {
      action: 'device-added',
      at: new Date().toISOString(),
      caseId: state.store.info.caseId,
      registeredDevice: { deviceId: key.record.deviceId, alg: key.record.alg, publicKey: key.record.publicKey, kinds: ['capture'] },
      nonce: randomBytes(16).toString('hex'),
    });
    const seq = state.lines.length + 1;
    await state.store.commitLog(new Map([[`log/${seq}.jsonl`, new TextEncoder().encode(`${next.line}\n`)]]), new Date());
    assert.equal((await checkAnyCase(d)).ok, false);
    const target = join(root, 'forged-locked');
    const r = await cli(['case', 'encrypt', d, target, '--passphrase', 'env:PP', '--no-timestamp', '--no-device']);
    assert.notEqual(r.code, 0);
    assert.match(r.text, /key-holder line|does not pass/u);
    assert.equal(await readdir(target).then(() => true, () => false), false, 'nothing was encrypted');
  });

  it('moves an older case with several device lines in one step, and never leaves half a case', async () => {
    setActiveDevice(await unlockDevice(DP, env));
    const old = join(root, 'older');
    try {
      await initCase(old, {});
      await removeOrNote(old, 'note', { note: 'eins' });
      await removeOrNote(old, 'note', { note: 'zwei' });
    } finally {
      setActiveDevice(undefined);
    }
    // A target that is not empty is refused before anything is written.
    const busy = join(root, 'busy');
    await mkdir(busy);
    await writeFile(join(busy, 'x.txt'), 'x');
    assert.notEqual((await cli(['case', 'migrate', old, busy, ...dev])).code, 0);
    const moved = join(root, 'moved');
    const r = await cli(['case', 'migrate', old, moved, ...dev]);
    assert.equal(r.code, 0, r.text);
    const check = await checkAnyCase(moved);
    assert.equal(check.ok, true, JSON.stringify(check));
    assert.ok((check.devices?.signedLines ?? 0) >= 3);
    assert.deepEqual((await readdir(root)).filter((n) => n.includes('.ptp-move-')), [], 'no working folder is left');
  });

  it('opens an encrypted case made from a case with device lines', async () => {
    const d = join(root, 'signed');
    const locked = join(root, 'signed-locked');
    const enc = await cli(['case', 'encrypt', d, locked, '--passphrase', 'env:PP', '--no-timestamp', ...dev]);
    assert.equal(enc.code, 0, enc.text);
    const opened = join(root, 'signed-opened');
    const r = await cli(['case', 'open', locked, opened, '--passphrase', 'env:PP', '--no-timestamp', ...dev]);
    assert.equal(r.code, 0, r.text);
    assert.equal((await checkAnyCase(opened)).storage?.problems.length, 0);
  });
});
