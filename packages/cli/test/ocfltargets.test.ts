/**
 * What: Tests the targets of moving and opening cases, cases left
 *   incomplete, files in the case log's object that belong to no line, and
 *   the refusals for older and encrypted cases.
 * Why: A move or an opening must work into any empty folder (also one the
 *   system put hidden files into) and never leave something that passes as
 *   a case; every finding must reach the user.
 * Security/quality: Temporary folders only; the command line is run as a
 *   user would run it; no network (time-stamps are off).
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { addToCase, initCase, signPlainCase } from '../src/case.ts';
import { checkAnyCase } from '../src/caseops.ts';
import { readPin } from '../src/casesign.ts';
import { caseReportInput } from '../src/casereport.ts';
import { readOcflCase } from '../src/ocflcase.ts';
import { run } from '../src/run.ts';
import { saveBundle } from '../src/writer.ts';

let root = '';
let env: NodeJS.ProcessEnv = {};
const SP = 'signatur-passwort-456';
const PP = 'burst swarm slender curve ability various';

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-targets-'));
  env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg'), SP, PP };
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** Runs the command line; exit code, standard output and error text (test helper). */
async function cli(args: string[]): Promise<{ code: number; out: string; text: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await run([...args, '--lang', 'en', '--no-timestamp', '--no-device'], env, { out: (t) => out.push(t), err: (t) => err.push(t) });
  return { code, out: out.join('\n'), text: err.join('\n') };
}

/** Saves one capture with the real writer (test helper). */
async function capture(out: string, n: number): Promise<string> {
  await mkdir(out, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 16, 9, 0, n));
  const url = `https://example.com/${n}`;
  const c: Capture = {
    pdf: Uint8Array.of(1, 2, n), sha256: '', suggestedName: `p${n}.pdf`, baseName: `Seite${n}`, url, finalUrl: url,
    title: `Seite ${n} Hafen`, retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, n), notes: [],
    docInfo: buildPdfDocumentInfo({ url, title: `Seite ${n}`, retrievedAt: date, offsetMinutes: 60 }),
    articleBody: `Bericht ${n} über den Leuchtturm.`,
  };
  return (await saveBundle(out, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } })).folder;
}

/** A new older case (folder layout) with one capture, for one test only. */
async function olderCase(name: string): Promise<string> {
  const old = join(root, name);
  await initCase(old, {});
  await addToCase(old, await capture(join(root, `${name}-loose`), 1));
  return old;
}

/** A new encrypted case, for one test only. */
async function lockedCase(name: string): Promise<string> {
  const d = join(root, `${name}-plain`);
  assert.equal((await cli(['case', 'init', d])).code, 0);
  const locked = join(root, name);
  assert.equal((await cli(['case', 'encrypt', d, locked, '--passphrase', 'env:PP'])).code, 0);
  return locked;
}

describe('targets of moving and opening', () => {
  it('moves into a folder holding only hidden system files, and refuses a file or a used folder', async () => {
    const old = join(root, 'older');
    await initCase(old, {});
    await addToCase(old, await capture(join(root, 'loose'), 1));
    const hidden = join(root, 'hidden');
    await mkdir(join(hidden, '.fseventsd'), { recursive: true });
    await writeFile(join(hidden, '.DS_Store'), 'x');
    // A working folder left by a run that was cut short is cleared.
    const left = join(hidden, '.ptp-move-00000000-0000-4000-8000-000000000000');
    await mkdir(left);
    await writeFile(join(left, '.incomplete'), '');
    const r = await cli(['case', 'migrate', old, hidden]);
    assert.equal(r.code, 0, r.text);
    assert.equal((await checkAnyCase(hidden)).ok, true);
    assert.deepEqual((await readdir(hidden)).filter((n) => n.startsWith('.ptp-move-') || n === '.incomplete'), []);
    const file = join(root, 'a-file');
    await writeFile(file, 'x');
    const f = await cli(['case', 'migrate', old, file]);
    assert.notEqual(f.code, 0);
    assert.match(f.text, new RegExp(basename(file), 'u'), 'the message names the target');
    const used = join(root, 'used');
    await mkdir(used);
    await writeFile(join(used, 'notes.txt'), 'x');
    assert.notEqual((await cli(['case', 'migrate', old, used])).code, 0);
  });

  it('refuses a case that was not written completely', async () => {
    const d = join(root, 'marked');
    assert.equal((await cli(['case', 'migrate', await olderCase('marked-old'), d])).code, 0);
    await writeFile(join(d, '.incomplete'), '');
    try {
      const r = await cli(['case', 'check', d]);
      assert.notEqual(r.code, 0);
      assert.match(r.text, /marked as unfinished/u);
    } finally {
      await rm(join(d, '.incomplete'));
    }
  });

  it('opens into a folder holding only hidden system files, and checks the target before recording', async () => {
    const locked = await lockedCase('locked');
    const used = join(root, 'used-open');
    await mkdir(used);
    await writeFile(join(used, 'notes.txt'), 'x');
    const seal = async (): Promise<string> => readFile(join(locked, 'seal.jsonl'), 'utf8');
    const before = await seal();
    assert.notEqual((await cli(['case', 'open', locked, used, '--passphrase', 'env:PP'])).code, 0);
    assert.equal(await seal(), before, 'nothing was recorded for a refused target');
    const target = join(root, 'open-hidden');
    await mkdir(target);
    await writeFile(join(target, '.DS_Store'), 'x');
    const r = await cli(['case', 'open', locked, target, '--passphrase', 'env:PP']);
    assert.equal(r.code, 0, r.text);
    assert.equal((await checkAnyCase(target)).storage?.problems.length, 0);
  });
});

describe('findings and refusals', () => {
  it('reports log files that belong to no line, in check, its JSON event and the report', async () => {
    const d = join(root, 'stray');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    const state = await readOcflCase(d);
    await state.store.commitLog(new Map([['stamps/99.tsr', Uint8Array.of(0x30)], ['signatures/99.json', new TextEncoder().encode('{}\n')]]), new Date());
    const check = await checkAnyCase(d);
    assert.equal(check.ok, false);
    assert.ok(check.storage?.orphans?.includes('case log: stamps/99.tsr'), JSON.stringify(check.storage));
    const r = await cli(['case', 'check', d, '--json']);
    assert.notEqual(r.code, 0);
    const event = r.out.split('\n').map((l) => JSON.parse(l) as { event: string; storage?: { problems: string[] } }).find((e) => e.event === 'case');
    assert.ok((event?.storage?.problems.length ?? 0) >= 2);
    assert.match(r.text, /a file that belongs to no line: case log: stamps\/99\.tsr/u);
    const report = await caseReportInput(d, { locale: 'en' });
    assert.ok(report.check.problems.some((p) => p.startsWith('storage (OCFL), a file that belongs to no line:')));
  });

  it('checks a stamp added later to the case log', async () => {
    const d = join(root, 'late');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    const state = await readOcflCase(d);
    await state.store.commitLog(new Map([['stamps/1.late.tsr', Uint8Array.of(0x30, 0x00)]]), new Date());
    assert.equal((await checkAnyCase(d)).stamps.extraInvalid, 1);
  });

  it('asks for the passphrase when a signed older case is moved without it', async () => {
    const old = join(root, 'older-signed');
    // Pins go to the test configuration, never to the user's own.
    const made = await initCase(old, { signingPassphrase: SP, env });
    assert.equal((await readPin(`plain:${made.caseId}`, [], env)).pin?.fingerprint, made.fingerprint);
    await signPlainCase(old, SP, new Date(), env);
    const r = await cli(['case', 'migrate', old, join(root, 'older-signed-moved')]);
    assert.notEqual(r.code, 0);
    assert.match(r.text, /To move it, please give the passphrase of its signing key/u);
    assert.doesNotMatch(r.text, /case sign/u);
  });

  it('refuses steps on older and encrypted cases with the right reason', async () => {
    const old = await olderCase('older-steps');
    const handOver = await cli(['case', 'hand-over', old, '--to', 'Lab']);
    assert.notEqual(handOver.code, 0);
    assert.match(handOver.text, /older folder layout/u);
    const member = (await readdir(old)).find((n) => n.endsWith('__ptp')) as string;
    const stamp = await cli(['custody', join(old, member), '--stamp-missing']);
    assert.notEqual(stamp.code, 0);
    assert.match(stamp.text, /older folder layout/u);
    const note = await cli(['case', 'note', await lockedCase('locked-steps'), '--note', 'x']);
    assert.notEqual(note.code, 0);
    assert.match(note.text, /This case is encrypted/u);
    assert.doesNotMatch(note.text, /migrate/u);
  });

  it('finds captures of a case stored in OCFL among several search paths', async () => {
    const d = join(root, 'searchable');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    assert.equal((await cli(['case', 'add', d, await capture(join(root, 'loose2'), 2)])).code, 0);
    const other = join(root, 'loose3');
    await capture(other, 3);
    const r = await cli(['search', 'Hafen', d, other]);
    assert.equal(r.code, 0, r.text);
    assert.match(r.out, /^2 hit\(s\)/u);
  });

  it('says a refused encryption is about the case not being intact', async () => {
    const r = await cli(['case', 'encrypt', join(root, 'stray'), join(root, 'stray-locked'), '--passphrase', 'env:PP']);
    assert.notEqual(r.code, 0);
    assert.match(r.text, /not intact/u);
  });
});
