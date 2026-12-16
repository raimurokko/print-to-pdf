/**
 * What: Tests that a case is not written to while its storage holds files
 *   this tool would not have written, and the rules for the target of a
 *   move or an opening (only system entries, a lock, nothing of the user's
 *   removed), each with its own case.
 * Why: A later line must never make a planted file look as if it belonged
 *   to it; two runs must never mix; a user's files must never vanish.
 * Security/quality: Each test makes its own folders; temporary folders
 *   only; no network (time-stamps are off).
 */
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { addToCase, initCase } from '../src/case.ts';
import { checkAnyCase } from '../src/caseops.ts';
import { readOcflCase } from '../src/ocflcase.ts';
import { run } from '../src/run.ts';
import { saveBundle } from '../src/writer.ts';

let root = '';
let env: NodeJS.ProcessEnv = {};
const PP = 'burst swarm slender curve ability various';
let n = 0;

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-guard-'));
  env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg'), PP };
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** A fresh folder name under the test root (test helper). */
function fresh(name: string): string {
  n += 1;
  return join(root, `${name}-${n}`);
}

/** Runs the command line; exit code, standard output and error text (test helper). */
async function cli(args: string[], lang = 'en'): Promise<{ code: number; out: string; text: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await run([...args, '--lang', lang, '--no-timestamp', '--no-device'], env, { out: (t) => out.push(t), err: (t) => err.push(t) });
  return { code, out: out.join('\n'), text: err.join('\n') };
}

/** Saves one capture with the real writer (test helper). */
async function capture(out: string): Promise<string> {
  await mkdir(out, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 16, 9, 0, 1));
  const url = 'https://example.com/1';
  const c: Capture = {
    pdf: Uint8Array.of(1, 2, 3), sha256: '', suggestedName: 'p.pdf', baseName: 'Seite', url, finalUrl: url,
    title: 'Seite Hafen', retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, 3), notes: [],
    docInfo: buildPdfDocumentInfo({ url, title: 'Seite', retrievedAt: date, offsetMinutes: 60 }),
  };
  return (await saveBundle(out, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } })).folder;
}

/** An older case with one capture, to be moved (test helper). */
async function olderCase(): Promise<string> {
  const old = fresh('older');
  await initCase(old, {});
  await addToCase(old, await capture(fresh('loose')));
  return old;
}

describe('no writing while the storage has findings', () => {
  it('refuses a note while a file for a line that does not exist lies in the log object', async () => {
    const d = fresh('orphan-log');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    await (await readOcflCase(d)).store.commitLog(new Map([['device-signatures/2.dsig', new TextEncoder().encode('{}\n')]]), new Date());
    for (let i = 0; i < 2; i += 1) {
      const r = await cli(['case', 'note', d, '--note', 'x']);
      assert.notEqual(r.code, 0);
      assert.match(r.text, /holds files this tool would not have written/u);
    }
    const check = await checkAnyCase(d);
    assert.equal(check.ok, false);
    assert.deepEqual(check.storage?.orphans, ['case log: device-signatures/2.dsig']);
  });

  it('finds chain files for lines a capture does not have, and refuses custody steps then', async () => {
    const d = fresh('orphan-chain');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    assert.equal((await cli(['case', 'add', d, await capture(fresh('loose'))])).code, 0);
    const state = await readOcflCase(d);
    const member = state.members[0] as NonNullable<(typeof state.members)[0]>;
    await state.store.commitCapture(member.captureId, new Map([['custody/99.tsr', Uint8Array.of(0x30)], ['custody/5.late.tsr', Uint8Array.of(0x30)]]), new Date());
    const check = await checkAnyCase(d);
    assert.equal(check.ok, false);
    assert.deepEqual([...(check.storage?.orphans ?? [])].sort(), [`${member.folder}: custody/5.late.tsr`, `${member.folder}: custody/99.tsr`]);
    const r = await cli(['custody', join(d, member.folder), '--action', 'note', '--note', 'x']);
    assert.notEqual(r.code, 0);
    assert.equal((await cli(['case', 'encrypt', d, fresh('locked'), '--passphrase', 'env:PP'])).code === 0, false);
  });

  it('names the findings in German, too', async () => {
    const d = fresh('orphan-de');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    await (await readOcflCase(d)).store.commitLog(new Map([['stamps/7.tsr', Uint8Array.of(0x30)]]), new Date());
    const r = await cli(['case', 'check', d], 'de');
    assert.match(r.text, /Datei zu einer Zeile, die es nicht gibt: case log: stamps\/7\.tsr/u);
    assert.doesNotMatch(r.text, /not a file this tool writes/u);
    await writeFile(join(d, '.incomplete'), '');
    const inc = await cli(['case', 'check', d], 'de');
    assert.match(inc.text, /nicht fertig geschrieben/u);
  });
});

describe('targets of moving and opening', () => {
  it('refuses a target holding hidden entries that are not system entries, and keeps them', async () => {
    for (const [name, isDir] of [['.ptp-staging', true], ['.env', false], ['.git', true], ['.ptp-move-notes', true]] as const) {
      const target = fresh('target');
      await mkdir(target);
      if (isDir) {
        await mkdir(join(target, name));
        await writeFile(join(target, name, 'mine.txt'), 'mine');
      } else await writeFile(join(target, name), 'SECRET=1');
      const r = await cli(['case', 'migrate', await olderCase(), target]);
      assert.notEqual(r.code, 0, name);
      assert.ok((await readdir(target)).includes(name), `${name} is kept`);
      if (isDir) assert.equal(await readFile(join(target, name, 'mine.txt'), 'utf8'), 'mine');
      assert.equal((await readdir(target)).includes('.incomplete'), false, 'no marker left');
    }
  });

  it('refuses a target named like a working folder', async () => {
    const r = await cli(['case', 'migrate', await olderCase(), join(root, '.ptp-move-mine')]);
    assert.notEqual(r.code, 0);
  });

  it('refuses a target another run has claimed, and leaves its marker alone', async () => {
    const target = fresh('claimed');
    await mkdir(target);
    await writeFile(join(target, '.incomplete'), '');
    assert.notEqual((await cli(['case', 'migrate', await olderCase(), target])).code, 0);
    assert.deepEqual(await readdir(target), ['.incomplete']);
  });

  it('does not list or write a member of an incomplete case or of a working folder', async () => {
    const d = fresh('incomplete-member');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    assert.equal((await cli(['case', 'add', d, await capture(fresh('loose'))])).code, 0);
    const member = (await readOcflCase(d)).members[0]?.folder as string;
    await writeFile(join(d, '.incomplete'), '');
    assert.notEqual((await cli(['custody', join(d, member), '--list'])).code, 0);
    const work = join(root, '.ptp-move-11111111-1111-4111-8111-111111111111');
    assert.equal((await cli(['case', 'migrate', await olderCase(), fresh('moved')])).code, 0);
    await mkdir(work);
    assert.notEqual((await cli(['case', 'note', work, '--note', 'x'])).code, 0);
  });

  it('refuses stamp-missing on a capture in an encrypted case without pointing to migrate', async () => {
    const d = fresh('to-lock');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    const locked = fresh('locked');
    assert.equal((await cli(['case', 'encrypt', d, locked, '--passphrase', 'env:PP'])).code, 0);
    const r = await cli(['custody', join(locked, 'x'), '--stamp-missing']);
    assert.notEqual(r.code, 0);
    assert.match(r.text, /This case is encrypted/u);
    assert.doesNotMatch(r.text, /migrate/u);
  });
});
