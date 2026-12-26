/**
 * What: Tests for case files on disk: opening, taking captures in, noting
 *   removals, checking the whole case in both directions, and proofs for
 *   single captures, also through the command line.
 * Why: A case must reveal a capture that was taken out or slipped in, a
 *   capture that changed, and a damaged log; a proof must hold on its own
 *   and fail for the wrong capture.
 * Security/quality: Uses capture folders made by the real writer in a
 *   temporary place; checks that "add" copies and leaves the original as it
 *   is, that "remove" deletes nothing, that a damaged log is never extended
 *   and that every line and proof fits the published schemas.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { cp, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { after, describe, it } from 'node:test';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture, type CaseProof } from '@print-to-pdf/core';
import { addToCase, CaseError, checkCase, checkProof, initCase, proveInCase, removeOrNote } from '../src/case.ts';
import { run } from '../src/run.ts';
import { checkAnyCase, readAnyCase } from '../src/caseops.ts';
import { saveBundle } from '../src/writer.ts';
import { checkSchema } from '../../core/test/schema-check.ts';

const schema = async (name: string): Promise<Record<string, unknown>> => JSON.parse(await readFile(new URL(`../../../schema/${name}`, import.meta.url), 'utf8')) as Record<string, unknown>;

let root = '';
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** Saves one small capture with the real writer (test helper). */
async function capture(out: string, n: number): Promise<string> {
  const date = new Date(Date.UTC(2026, 11, 13, 9, 0, n));
  const c: Capture = {
    pdf: Uint8Array.of(1, 2, n), sha256: '', suggestedName: `p${n}.pdf`, baseName: `p${n}`, url: `https://example.com/${n}`, finalUrl: `https://example.com/${n}`,
    title: `Page ${n}`, retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, n), notes: [],
    docInfo: buildPdfDocumentInfo({ url: `https://example.com/${n}`, title: `Page ${n}`, retrievedAt: date, offsetMinutes: 60 }),
  };
  await mkdir(out, { recursive: true });
  const saved = await saveBundle(out, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } });
  return saved.folder;
}

describe('case files', () => {
  it('opens a case, takes captures in as copies and checks complete', async () => {
    root = await mkdtemp(join(tmpdir(), 'ptp-case-'));
    const loose = join(root, 'loose');
    const a = await capture(loose, 1);
    const b = await capture(loose, 2);
    const dir = join(root, 'case');
    const opened = await initCase(dir, { title: 'Test', actor: 'A/1', performerRole: 'investigator' });
    assert.equal(opened.event.action, 'opened');
    assert.equal(opened.event.performerRole, 'investigator');
    await assert.rejects(initCase(dir), (e: unknown) => e instanceof CaseError && e.reason === 'exists');
    await addToCase(dir, a);
    const added = await addToCase(dir, b, { note: 'from field team', actor: 'B/2', performerRole: 'custodian' });
    assert.equal(added.event.members, 2);
    assert.deepEqual([added.event.actor, added.event.performerRole], ['B/2', 'custodian']);
    await assert.rejects(addToCase(dir, a), (e: unknown) => e instanceof CaseError && e.reason === 'duplicate');
    // The originals stay where they were, with their chains.
    assert.ok((await readdir(loose)).some((n) => n.endsWith('_custody.jsonl')));
    const names = await readdir(dir);
    assert.equal(names.filter((n) => n.endsWith('_custody.jsonl')).length, 2);
    const check = await checkCase(dir);
    assert.equal(check.ok, true, JSON.stringify(check));
    assert.equal(check.members, 2);
    const eventSchema = await schema('case-event-v1.schema.json');
    for (const line of (await readFile(join(dir, 'case-log.jsonl'), 'utf8')).split('\n').filter((l) => l !== '')) assert.deepEqual(checkSchema(JSON.parse(line), eventSchema), []);
    assert.deepEqual(checkSchema(JSON.parse(await readFile(join(dir, 'case.json'), 'utf8')), await schema('case-v1.schema.json')), []);
  });

  it('takes the private record into an unencrypted case only when asked for', async () => {
    const loose = join(root, 'private');
    const a = await capture(loose, 7);
    const b = await capture(loose, 8);
    for (const folder of [a, b]) await writeFile(`${folder}_private.json`, '{}\n', { mode: 0o600 });
    const dir = join(root, 'case-private');
    await initCase(dir);
    const left = await addToCase(dir, a);
    assert.equal(left.privateRecordLeft, true);
    const taken = await addToCase(dir, b, { withPrivateRecord: true });
    assert.equal(taken.privateRecordLeft, undefined);
    const names = await readdir(dir);
    assert.deepEqual(names.filter((n) => n.endsWith('_private.json')), [`${basename(b)}_private.json`]);
    // The original private records stay next to the captures.
    assert.equal((await readdir(loose)).filter((n) => n.endsWith('_private.json')).length, 2);
  });

  it('finds captures taken out or slipped in without an event, and changed ones', async () => {
    const dir = join(root, 'case');
    const names = (await readdir(dir)).filter((n) => n.endsWith('__ptp'));
    const first = names[0] as string;
    await cp(join(dir, first), join(root, 'saved-away'), { recursive: true });
    await rm(join(dir, first), { recursive: true });
    const slipped = await capture(join(root, 'other'), 3);
    await cp(slipped, join(dir, slipped.split(/[\\/]/u).pop() as string), { recursive: true });
    const bad = await checkCase(dir);
    assert.equal(bad.ok, false);
    assert.deepEqual(bad.missing, [first]);
    assert.equal(bad.unlisted.length, 1);
    await cp(join(root, 'saved-away'), join(dir, first), { recursive: true });
    await rm(join(dir, bad.unlisted[0] as string), { recursive: true });
    await writeFile(join(dir, first, 'manifest.json'), '{"schema":"x","captureId":"y"}');
    assert.deepEqual((await checkCase(dir)).changed, [first]);
    await rm(join(dir, first), { recursive: true });
    await cp(join(root, 'saved-away'), join(dir, first), { recursive: true });
    assert.equal((await checkCase(dir)).ok, true);
  });

  it('records a removal without deleting, and refuses to extend a damaged log', async () => {
    const dir = join(root, 'case');
    const names = (await readdir(dir)).filter((n) => n.endsWith('__ptp'));
    const gone = names[1] as string;
    const r = await removeOrNote(dir, 'removed', { which: gone, note: 'duplicate of another source' });
    assert.equal(r.event.members, 1);
    assert.ok((await readdir(dir)).includes(gone), 'nothing is deleted');
    assert.deepEqual((await checkCase(dir)).unlisted, [gone]);
    await rm(join(dir, gone), { recursive: true });
    assert.equal((await checkCase(dir)).ok, true);
    const log = join(dir, 'case-log.jsonl');
    const good = await readFile(log, 'utf8');
    await writeFile(log, good.replace('"members":2', '"members":5'));
    await assert.rejects(removeOrNote(dir, 'note', { note: 'x' }), (e: unknown) => e instanceof CaseError && e.reason === 'broken');
    await writeFile(log, good);
  });

  it('proves membership on its own and through the command line', async () => {
    const dir = join(root, 'case');
    const member = (await readdir(dir)).filter((n) => n.endsWith('__ptp'))[0] as string;
    const proof = await proveInCase(dir, member);
    assert.deepEqual(checkSchema(JSON.parse(JSON.stringify(proof)), await schema('case-proof-v1.schema.json')), []);
    assert.equal((await checkProof(proof, join(dir, member))).manifest, 'matches');
    // An earlier event still proves membership at that time.
    const early = await proveInCase(dir, member, 2);
    assert.equal(early.size, 1);
    assert.equal((await checkProof(early)).ok, true);
    assert.equal((await checkProof({ ...proof, captureId: '00000000-0000-4000-8000-000000000000' } as CaseProof)).ok, false);
    // A different capture folder must not pass as the proven one.
    const stranger = join(root, 'other', (await readdir(join(root, 'other'))).find((n) => n.endsWith('__ptp')) as string);
    assert.deepEqual(await checkProof(proof, stranger), { ok: false, problem: 'folder', manifest: 'differs' });

    const lines: string[] = [];
    const io = { out: (t: string) => lines.push(t), err: (t: string) => lines.push(t) };
    assert.equal(await run(['case', 'check', dir, '--lang', 'en'], {}, io), 0);
    assert.match(lines.join('\n'), /Case complete and unchanged: 1 capture/u);
    const file = join(root, 'proof.json');
    const out: string[] = [];
    assert.equal(await run(['case', 'prove', dir, member, '--lang', 'en'], {}, { out: (t) => out.push(t), err: () => undefined }), 0);
    await writeFile(file, out.join('\n'));
    lines.length = 0;
    assert.equal(await run(['case', 'verify-proof', file, join(dir, member), '--lang', 'en'], {}, io), 0);
    assert.match(lines.join('\n'), /belongs to the case.*capture folder matches/u);
    assert.equal(await run(['case', 'frobnicate', dir], {}, io), 2);
    // A case in the older folder layout is not extended; it moves first.
    lines.length = 0;
    assert.equal(await run(['case', 'note', dir, '--note', 'checked', '--no-timestamp', '--lang', 'en'], {}, io), 2);
    assert.match(lines.join('\n'), /case migrate/u);
    const moved = join(root, 'moved');
    assert.equal(await run(['case', 'migrate', dir, moved, '--lang', 'en'], {}, io), 0, lines.join('\n'));
    // --role reaches the case log through the command line.
    assert.equal(await run(['case', 'note', moved, '--note', 'checked', '--actor', 'C/3', '--role', 'examiner', '--no-timestamp', '--lang', 'en'], {}, io), 0);
    const last = JSON.parse((await readAnyCase(moved)).lines.at(-1) as string) as { actor?: string; performerRole?: string };
    assert.deepEqual([last.actor, last.performerRole], ['C/3', 'examiner']);
    assert.equal((await checkAnyCase(moved)).ok, true);
    assert.equal((await checkCase(dir)).ok, true, 'the old case stays as it was');
  });
});
