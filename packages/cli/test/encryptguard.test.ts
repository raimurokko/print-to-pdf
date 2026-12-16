/**
 * What: Tests what "case encrypt" lets through: device findings only on
 *   purpose (and then visible in the seal), never a case whose signing key
 *   was taken out, and only the state that was checked; plus the pin of a
 *   new case going to the configuration given.
 * Why: Inside an encrypted case findings can only be seen with a key; an
 *   encrypted case must never check "OK" without a key while it hides one.
 * Security/quality: Temporary folders and a test configuration folder only;
 *   no network (time-stamps are off).
 */
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { nextCaseLine } from '@print-to-pdf/core';
import { checkAnyCase } from '../src/caseops.ts';
import { readPin } from '../src/casesign.ts';
import { initOcflCase, ocflCaseHeads, ocflRemoveOrNote, readOcflCase } from '../src/ocflcase.ts';
import { run } from '../src/run.ts';

let root = '';
let env: NodeJS.ProcessEnv = {};
const SP = 'signatur-passwort-456';
const PP = 'burst swarm slender curve ability various';

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-encguard-'));
  env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg'), SP, PP };
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** Runs the command line; exit code, standard output and error text (test helper). */
async function cli(args: string[], extra: NodeJS.ProcessEnv = {}): Promise<{ code: number; out: string; text: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await run([...args, '--lang', 'en', '--no-timestamp', '--no-device'], { ...env, ...extra }, { out: (t) => out.push(t), err: (t) => err.push(t) });
  return { code, out: out.join('\n'), text: err.join('\n') };
}

/** Adds a line that names a device but carries no signature (test helper). */
async function lineWithoutDeviceSignature(dir: string): Promise<void> {
  const state = await readOcflCase(dir);
  const next = await nextCaseLine(state.lines[state.lines.length - 1], state.members, { action: 'note', note: 'from a device', device: randomUUID(), at: new Date().toISOString(), caseId: state.store.info.caseId });
  await state.store.commitLog(new Map([[`log/${state.lines.length + 1}.jsonl`, new TextEncoder().encode(`${next.line}\n`)]]), new Date());
}

describe('case encrypt', () => {
  it('refuses a case with device findings, and on purpose writes their number into the seal', async () => {
    const d = join(root, 'devices');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    await lineWithoutDeviceSignature(d);
    assert.ok(((await checkAnyCase(d)).devices?.problems.length ?? 0) > 0);
    const refused = await cli(['case', 'encrypt', d, join(root, 'devices-locked'), '--passphrase', 'env:PP']);
    assert.notEqual(refused.code, 0);
    assert.match(refused.text, /device findings and is therefore not encrypted/u);
    const locked = join(root, 'devices-locked-2');
    const made = await cli(['case', 'encrypt', d, locked, '--passphrase', 'env:PP', '--despite-device-findings']);
    assert.equal(made.code, 0, made.text);
    // Without any key, the check says the case hides device findings.
    const check = await cli(['case', 'check', locked, '--json']);
    assert.match(check.text, /encrypted despite 1 device finding/u);
    const event = check.out.split('\n').map((l) => JSON.parse(l) as { event: string; acceptedDeviceFindings?: number }).find((e) => e.event === 'case');
    assert.equal(event?.acceptedDeviceFindings, 1);
    assert.match(await readFile(join(locked, 'seal.jsonl'), 'utf8'), /"deviceFindings":1/u);
  });

  it('refuses a case whose signing key was taken out of case.json', async () => {
    const d = join(root, 'unsigned-now');
    assert.equal((await cli(['case', 'init', d, '--signing-passphrase', 'env:SP'])).code, 0);
    assert.equal((await cli(['case', 'note', d, '--note', 'a'])).code, 0);
    const file = join(d, 'case.json');
    const info = JSON.parse(await readFile(file, 'utf8')) as Record<string, unknown>;
    delete info['signing'];
    await writeFile(file, `${JSON.stringify(info, null, 2)}\n`);
    const check = await checkAnyCase(d);
    assert.equal(check.ok, false);
    assert.ok(check.signatures?.problems.some((p) => p.includes('was the key removed')), JSON.stringify(check.signatures));
    // On a device that never saw the case (no pin), the check itself must
    // stop it; with the pin, the guard already does.
    const r = await cli(['case', 'encrypt', d, join(root, 'unsigned-now-locked'), '--passphrase', 'env:PP'], { PRINT_TO_PDF_CONFIG_DIR: join(root, 'fresh-cfg') });
    assert.notEqual(r.code, 0);
    assert.match(r.text, /not intact/u);
    const pinned = await cli(['case', 'encrypt', d, join(root, 'unsigned-now-locked-2'), '--passphrase', 'env:PP']);
    assert.notEqual(pinned.code, 0);
  });

  it('sees every change of the stored case in its heads', async () => {
    const d = join(root, 'heads');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    const before = await ocflCaseHeads(d);
    assert.equal(await ocflCaseHeads(d), before);
    assert.equal((await cli(['case', 'note', d, '--note', 'b'])).code, 0);
    assert.notEqual(await ocflCaseHeads(d), before);
  });
});

describe('a new case', () => {
  it('stores its pin in the configuration it was given', async () => {
    const other = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'other-cfg') };
    const made = await initOcflCase(join(root, 'pinned'), { signingPassphrase: SP, env: other });
    assert.equal((await readPin(`plain:${made.caseId}`, [], other)).pin?.fingerprint, made.fingerprint);
  });
});

describe('a case that changes while it is encrypted', () => {
  it('is not encrypted when a line is added between the check and writing it out', async () => {
    const d = join(root, 'changing');
    await initOcflCase(d, { env });
    const target = join(root, 'changing-locked');
    const err: string[] = [];
    const code = await run(['case', 'encrypt', d, target, '--passphrase', 'env:PP', '--lang', 'en', '--no-timestamp', '--no-device'], env, { out: () => undefined, err: (t) => err.push(t) }, {
      pause: async (point) => {
        if (point === 'encrypt-checked') await ocflRemoveOrNote(d, 'note', { note: 'added meanwhile' });
      },
    });
    assert.notEqual(code, 0);
    assert.match(err.join('\n'), /changed while it was being checked/u);
    assert.equal(await readFile(join(target, 'seal.jsonl'), 'utf8').then(() => true, () => false), false, 'nothing was encrypted');
  });
});
