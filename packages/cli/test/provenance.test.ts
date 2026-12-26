/**
 * What: Tests for provenance on disk: "copied" when a capture is taken into
 *   a case, chain heads in the case log, hand-over and receipt (of one
 *   capture and of a whole case), receipt files, the readable list,
 *   catching up missing stamps, and the role check of "case check".
 * Why: Who had a capture when must be answerable from the files alone; a
 *   chain cut back after the case log anchored it, or a receipt that answers
 *   nothing, must show.
 * Security/quality: Uses capture folders made by the real writer in a
 *   temporary place and a stand-in stamper (fixed bytes), so no network is
 *   used. Checks that stamps are never replaced and that receipts hold no
 *   more than the chain already shows.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { after, describe, it } from 'node:test';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture, type CaseEvent, type CustodyEvent } from '@print-to-pdf/core';
import { addToCase, CaseError, caseTransfer, checkCase, initCase, recordChainHead } from '../src/case.ts';
import { addCustodyEvent, CustodyError, listCustody, stampMissing, writeReceipt, type LineStamper } from '../src/custody.ts';
import { saveBundle } from '../src/writer.ts';

let root = '';
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** Saves one small capture with the real writer (test helper). */
async function capture(out: string, n: number): Promise<string> {
  const date = new Date(Date.UTC(2026, 11, 15, 9, 0, n));
  const c: Capture = {
    pdf: Uint8Array.of(1, 2, n), sha256: '', suggestedName: `p${n}.pdf`, baseName: `p${n}`, url: `https://example.com/${n}`, finalUrl: `https://example.com/${n}`,
    title: `Page ${n}`, retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, n), notes: [],
    docInfo: buildPdfDocumentInfo({ url: `https://example.com/${n}`, title: `Page ${n}`, retrievedAt: date, offsetMinutes: 60 }),
  };
  await mkdir(out, { recursive: true });
  const saved = await saveBundle(out, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date, actor: 'A', performerRole: 'investigator' } });
  return saved.folder;
}

/** A stand-in stamper: fixed bytes per authority, counted (test helper). */
function fakeStamper(extras = 0): LineStamper & { calls: number } {
  const s = (async () => {
    s.calls += 1;
    return { response: Uint8Array.of(0x30, 1), genTime: new Date(), extra: Array.from({ length: extras }, (_, i) => Uint8Array.of(0x30, 2 + i)) };
  }) as unknown as LineStamper & { calls: number };
  s.calls = 0;
  return s;
}

const chainOf = async (file: string): Promise<CustodyEvent[]> => (await readFile(file, 'utf8')).split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as CustodyEvent);

describe('provenance of captures', () => {
  it('records the collector role, hand-over, receipt, result file and receipt file in the chain', async () => {
    root = await mkdtemp(join(tmpdir(), 'ptp-prov-'));
    const loose = join(root, 'loose');
    const a = await capture(loose, 1);
    const file = join(loose, `${basename(a)}_custody.jsonl`);
    assert.equal((await chainOf(file))[0]?.performerRole, 'investigator');
    // A receipt without a hand-over is refused before anything is written.
    await assert.rejects(addCustodyEvent(a, { action: 'received' }), (e: unknown) => e instanceof CustodyError && e.reason === 'no-handover');
    const exported = join(root, 'export.json');
    await writeFile(exported, '{"x":1}');
    const ex = await addCustodyEvent(a, { action: 'exported', target: 'MISP', resultFile: exported });
    assert.match(ex.event.resultSha256 ?? '', /^[0-9a-f]{64}$/u);
    await addCustodyEvent(a, { action: 'handed-over', target: 'Kanzlei', location: 'Berlin' });
    await addCustodyEvent(a, { action: 'handed-over', target: 'Gericht' });
    // Two open hand-overs: the receipt must say which one it answers.
    await assert.rejects(addCustodyEvent(a, { action: 'received' }), (e: unknown) => e instanceof CustodyError && e.reason === 'which-handover');
    const got = await addCustodyEvent(a, { action: 'received', answers: 3, actor: 'K', performerRole: 'recipient' }, new Date(), fakeStamper(1));
    assert.deepEqual(got.event.answers?.seq, 3);
    // Stamps go to <seq>.tsr and further ones to <seq>.2.tsr.
    assert.deepEqual((await readdir(join(loose, `${basename(a)}_custody`))).sort(), ['5.2.tsr', '5.tsr']);
    const listed = await listCustody(a);
    assert.deepEqual(listed.open, [4]);
    assert.deepEqual(listed.rows.map((r) => r.stamps), [0, 0, 0, 0, 2]);
    // The receipt holds the line, its hash, the chain hash and the stamps.
    const receiptFile = join(root, 'receipt.json');
    const receipt = await writeReceipt(receiptFile, a, 5);
    assert.equal(receipt.line, (await readFile(file, 'utf8')).split('\n')[4]);
    assert.equal(receipt.timestamps.length, 2);
    await assert.rejects(writeReceipt(receiptFile, a, 5), /EEXIST/u);
  });

  it('catches up missing stamps without ever replacing one', async () => {
    const loose = join(root, 'loose2');
    const a = await capture(loose, 2);
    await addCustodyEvent(a, { action: 'note', note: 'offline' });
    const stamp = fakeStamper();
    const first = await stampMissing(a, stamp);
    assert.deepEqual(first.stamped, [1, 2]);
    // Stamps added later get their own name and stay out of the order check.
    assert.deepEqual((await readdir(join(loose, `${basename(a)}_custody`))).sort(), ['1.late.tsr', '2.late.tsr']);
    const again = await stampMissing(a, stamp);
    assert.deepEqual(again.stamped, []);
    assert.equal(stamp.calls, 2);
  });
});

describe('provenance in a case', () => {
  it('continues the copied chain with "copied", names its head in the case log, and finds a chain cut back', async () => {
    const loose = join(root, 'loose3');
    const a = await capture(loose, 3);
    const dir = join(root, 'case');
    await initCase(dir);
    const added = await addToCase(dir, a, { actor: 'C', performerRole: 'custodian' });
    const name = basename(a);
    const copyChain = await chainOf(join(dir, `${name}_custody.jsonl`));
    assert.deepEqual(copyChain.map((e) => e.action), ['captured', 'copied']);
    assert.equal(copyChain[1]?.target, `case ${(JSON.parse(await readFile(join(dir, 'case.json'), 'utf8')) as { caseId: string }).caseId}`);
    assert.deepEqual(added.event.custodyHead, { seq: 2, sha256: copyChain[1]?.sha256 });
    // The original's chain is left as it was.
    assert.deepEqual((await chainOf(join(loose, `${name}_custody.jsonl`))).map((e) => e.action), ['captured']);
    // A custody event on the capture inside the case moves the case log on.
    const ev = await addCustodyEvent(join(dir, name), { action: 'validated', result: 'ok' }, new Date(), undefined, recordChainHead);
    assert.equal(ev.caseEvent?.seq, 3);
    const ok = await checkCase(dir);
    assert.equal(ok.ok, true, ok.problem);
    // Cutting the chain back to before the anchored head is found.
    const text = (await readFile(join(dir, `${name}_custody.jsonl`), 'utf8')).split('\n').filter((l) => l !== '');
    await writeFile(join(dir, `${name}_custody.jsonl`), `${text.slice(0, 2).join('\n')}\n`);
    const cut = await checkCase(dir);
    assert.equal(cut.ok, false);
    assert.deepEqual(cut.custodyMismatch, [name]);
  });

  it('pairs hand-over and receipt of the whole case and reports roles that were not assigned', async () => {
    const dir = join(root, 'case2');
    await initCase(dir, { actor: 'Lead', performerRole: 'custodian' });
    await caseTransfer(dir, 'role-assigned', { actor: 'Lead', performerRole: 'custodian' });
    await caseTransfer(dir, 'role-assigned', { actor: 'K', performerRole: 'recipient' });
    await assert.rejects(caseTransfer(dir, 'received', {}), (e: unknown) => e instanceof CaseError && e.reason === 'no-handover');
    const handed = await caseTransfer(dir, 'handed-over', { actor: 'Lead', performerRole: 'custodian', target: 'Kanzlei K' });
    const received = await caseTransfer(dir, 'received', { actor: 'K', performerRole: 'recipient' });
    assert.deepEqual(received.event.answers, { seq: handed.event.seq, sha256: handed.event.sha256 });
    await caseTransfer(dir, 'role-revoked', { actor: 'K', performerRole: 'recipient' });
    await caseTransfer(dir, 'handed-over', { actor: 'K', performerRole: 'recipient', target: 'Gericht' });
    const r = await checkCase(dir);
    assert.equal(r.ok, true, r.problem);
    assert.deepEqual(r.openHandovers, [7]);
    assert.deepEqual(r.roleHints?.map((h) => [h.seq, h.kind, h.actor]), [[7, 'not-assigned', 'K']]);
    const log = (await readFile(join(dir, 'case-log.jsonl'), 'utf8')).split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as CaseEvent);
    assert.deepEqual(log.map((e) => e.action), ['opened', 'role-assigned', 'role-assigned', 'handed-over', 'received', 'role-revoked', 'handed-over']);
  });
});
