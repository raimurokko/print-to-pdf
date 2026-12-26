/**
 * What: Tests for the capture history in the command line: the first
 *   custody event at saving, the custody command, the sealed private
 *   record and the collector options.
 * Why: The chain of custody and the private record are only worth
 *   something if they are written in the right place, checked by validate,
 *   and refused when damaged.
 * Security/quality: Everything runs in a temporary folder; no browser and
 *   no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, stat, writeFile, appendFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { checkFolder } from '../src/check.ts';
import { addCustodyEvent, CustodyError } from '../src/custody.ts';
import { OptionError, readOptions } from '../src/options.ts';
import { buildPrivateRecord } from '../src/privaterecord.ts';
import { privateRecordName, saveBundle } from '../src/writer.ts';

const date = new Date('2026-12-13T09:30:15Z');
const capture: Capture = {
  pdf: Uint8Array.of(1, 2, 3), sha256: '', suggestedName: 'a.pdf', baseName: 'a', url: 'https://example.com/a', finalUrl: 'https://example.com/a',
  title: 'A', retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, 3), notes: [],
  docInfo: buildPdfDocumentInfo({ url: 'https://example.com/a', title: 'A', retrievedAt: date, offsetMinutes: 60 }),
};

/** Saves one capture with chain and private record (test helper). */
async function save(out: string) {
  return saveBundle(out, capture, {
    pdf: capture.pdf,
    pdfa: { target: '2u', validated: false },
    tlp: 'TLP:CLEAR',
    makeRecord: (id, files) => evidenceForCapture(capture, { id, files, source: 'cli', collector: { pseudonym: 'Team-A' } }),
    makeReport: (record, files, sealed) => new TextEncoder().encode(`report ${record.captureId} ${files.length} ${sealed}\n`),
    makePrivateRecord: (id, cid) => buildPrivateRecord(id, cid, { outDir: out, collectorIp: '203.0.113.9' }, date),
    custody: { now: () => date, actor: 'Team-A' },
  });
}

describe('capture history (command line)', () => {
  it('starts the chain, seals the private record and lets validate check both', async () => {
    const out = await mkdtemp(join(tmpdir(), 'ptp-hist-'));
    try {
      const saved = await save(out);
      assert.ok(saved.custodyPath?.endsWith(`${saved.id}_custody.jsonl`));
      assert.equal(saved.privatePath, join(out, privateRecordName(saved.id)));
      // Windows has no POSIX file modes; access there follows the user profile's folder rights.
      if (process.platform !== 'win32') assert.equal(((await stat(saved.privatePath as string)).mode & 0o777).toString(8), '600');
      const manifest = JSON.parse(await readFile(join(saved.folder, 'manifest.json'), 'utf8'));
      assert.equal(manifest.captureId, saved.record.captureId);
      assert.match(manifest.privateRecord.sha256, /^[0-9a-f]{64}$/u);
      assert.ok(manifest.files.some((f: { path: string }) => f.path === 'capture-report.md'));
      // The collector's IP is only in the private record, not in the folder.
      for (const f of manifest.files as Array<{ path: string }>) assert.ok(!(await readFile(join(saved.folder, f.path), 'utf8')).includes('203.0.113.9'), f.path);
      assert.ok((await readFile(saved.privatePath as string, 'utf8')).includes('203.0.113.9'));

      const good = await checkFolder(saved.folder);
      assert.equal(good.ok, true);
      assert.deepEqual([good.custody?.status, good.custody?.events, good.privateRecord], ['valid', 1, 'matches']);

      const added = await addCustodyEvent(saved.folder, { action: 'handed-over', target: 'Lawyer', actor: 'Team-A', performerRole: 'custodian' }, date);
      assert.equal(added.event.seq, 2);
      assert.equal(added.event.performerRole, 'custodian');
      assert.equal((await checkFolder(saved.folder)).custody?.events, 2);

      // A changed private record or chain makes the capture fail validate.
      await appendFile(saved.privatePath as string, ' ');
      assert.equal((await checkFolder(saved.folder)).privateRecord, 'differs');
      const chain = await readFile(saved.custodyPath as string, 'utf8');
      await writeFile(saved.custodyPath as string, chain.replace('Lawyer', 'Someone else'));
      const bad = await checkFolder(saved.folder);
      assert.equal(bad.ok, false);
      assert.equal(bad.custody?.status, 'invalid');
      await assert.rejects(addCustodyEvent(saved.folder, { action: 'note' }), (e: unknown) => e instanceof CustodyError && e.reason === 'broken');
    } finally {
      await rm(out, { recursive: true, force: true });
    }
  });

  it('adds no chain to captures that have none (no untrue "captured" line)', async () => {
    const out = await mkdtemp(join(tmpdir(), 'ptp-hist-'));
    try {
      const saved = await saveBundle(out, capture, {
        pdf: capture.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR',
        makeRecord: (id, files) => evidenceForCapture(capture, { id, files, source: 'cli' }),
      });
      await assert.rejects(addCustodyEvent(saved.folder, { action: 'note' }), (e: unknown) => e instanceof CustodyError && e.reason === 'no-chain');
      const check = await checkFolder(saved.folder);
      assert.equal(check.custody, undefined);
      assert.equal(check.privateRecord, undefined);
    } finally {
      await rm(out, { recursive: true, force: true });
    }
  });
});

describe('collector and custody options', () => {
  it('reads pseudonym, persona and the private-record options', () => {
    const o = readOptions(['l.txt', '--collector', 'Team-A', '--persona', 'research account', '--private-record', '--collector-ip', '203.0.113.9'], {});
    assert.deepEqual([o.collector, o.persona, o.privateRecord, o.collectorIp], ['Team-A', 'research account', true, '203.0.113.9']);
    assert.equal(readOptions(['l.txt'], { PRINT_TO_PDF_COLLECTOR: 'Env-Name' }).collector, 'Env-Name');
  });

  it('refuses real name or IP without --private-record, and bad IPs', () => {
    assert.throws(() => readOptions(['l.txt', '--collector-name', 'Real Name'], {}), (e: unknown) => e instanceof OptionError && e.option === 'collector');
    assert.throws(() => readOptions(['l.txt', '--private-record', '--collector-ip', '999.1.1.1'], {}), (e: unknown) => e instanceof OptionError && e.option === 'collector');
  });

  it('reads custody events and refuses "captured" and unknown kinds', () => {
    const o = readOptions(['custody', 'folder', '--action', 'handed-over', '--to', 'Court'], {});
    assert.deepEqual(o.custody, { mode: 'add', action: 'handed-over', target: 'Court' });
    const r = readOptions(['custody', 'folder', '--action', 'received', '--actor', 'Team-B', '--role', 'Recipient', '--event', '2', '--location', 'Berlin'], {});
    assert.deepEqual(r.custody, { mode: 'add', action: 'received', actor: 'Team-B', performerRole: 'recipient', location: 'Berlin', answers: 2 });
    // A hand-over needs its recipient; --event only for a receipt.
    assert.throws(() => readOptions(['custody', 'folder', '--action', 'handed-over'], {}), (e: unknown) => e instanceof OptionError && e.option === 'action');
    assert.throws(() => readOptions(['custody', 'folder', '--action', 'note', '--event', '2'], {}), (e: unknown) => e instanceof OptionError && e.option === 'action');
    // List and catching up stamps are modes of their own, never mixed with an event.
    assert.equal(readOptions(['custody', 'folder', '--list'], {}).custody?.mode, 'list');
    assert.equal(readOptions(['custody', 'folder', '--stamp-missing'], {}).custody?.mode, 'stamp-missing');
    assert.throws(() => readOptions(['custody', 'folder', '--list', '--action', 'note'], {}), (e: unknown) => e instanceof OptionError && e.option === 'action');
    assert.throws(() => readOptions(['custody', 'folder'], {}), (e: unknown) => e instanceof OptionError && e.option === 'action');
    assert.throws(() => readOptions(['custody', 'folder', '--action', 'exported', '--result-file', 'a', '--result-capture', 'b'], {}), (e: unknown) => e instanceof OptionError && e.option === 'action');
    // Case-wide hand-over and roles.
    assert.equal(readOptions(['case', 'hand-over', 'akte', '--to', 'Kanzlei'], {}).caseCommand?.to, 'Kanzlei');
    assert.throws(() => readOptions(['case', 'hand-over', 'akte'], {}), (e: unknown) => e instanceof OptionError && e.option === 'case');
    assert.equal(readOptions(['case', 'role', 'akte', '--actor', 'A', '--role', 'examiner', '--revoke'], {}).caseCommand?.revoke, true);
    assert.throws(() => readOptions(['case', 'role', 'akte', '--actor', 'A'], {}), (e: unknown) => e instanceof OptionError && e.option === 'case');
    // Options a sub-command would not use are refused, not silently dropped.
    for (const args of [['case', 'receive', 'akte', '--to', 'X'], ['case', 'role', 'akte', '--actor', 'A', '--role', 'examiner', '--location', 'X'], ['case', 'note', 'akte', '--note', 'x', '--revoke'], ['case', 'hand-over', 'akte', '--to', 'X', '--event', '2'], ['case', 'open', 'akte', 'ziel', '--despite-device-findings'], ['case', 'rekey', 'akte', 'ziel', '--despite-device-findings'], ['case', 'check', 'akte', '--despite-device-findings']]) {
      assert.throws(() => readOptions(args, {}), (e: unknown) => e instanceof OptionError && e.option === 'case', args.join(' '));
    }
    // Accepting device findings is a choice for encrypting only.
    assert.equal(readOptions(['case', 'encrypt', 'akte', 'ziel', '--passphrase', 'env:PP', '--despite-device-findings'], {}).caseCommand?.despiteDeviceFindings, true);
    assert.throws(() => readOptions(['custody', 'folder', '--list', '--note', 'x'], {}), (e: unknown) => e instanceof OptionError && e.option === 'action');
    // --role when saving names the collector's part.
    assert.equal(readOptions(['--role', 'investigator', 'list.txt'], {}).performerRole, 'investigator');
    assert.throws(() => readOptions(['custody', 'folder', '--action', 'note', '--role', 'boss'], {}), (e: unknown) => e instanceof OptionError && e.option === 'action');
    // The same roles for case events.
    assert.equal(readOptions(['case', 'note', 'akte', '--note', 'x', '--role', 'Examiner'], {}).caseCommand?.performerRole, 'examiner');
    assert.equal(readOptions(['case', 'note', 'akte', '--note', 'x'], {}).caseCommand?.performerRole, undefined);
    assert.throws(() => readOptions(['case', 'note', 'akte', '--note', 'x', '--role', 'judge'], {}), (e: unknown) => e instanceof OptionError && e.option === 'case');
    for (const action of ['captured', 'stolen']) {
      assert.throws(() => readOptions(['custody', 'folder', '--action', action], {}), (e: unknown) => e instanceof OptionError && e.option === 'action');
    }
  });
});

describe('private record schema', () => {
  it('fits the published schema, with and without the optional values', async () => {
    const { checkSchema } = await import('../../core/test/schema-check.ts');
    const schema = JSON.parse(await readFile(new URL('../../../schema/private-record-v1.schema.json', import.meta.url), 'utf8')) as Record<string, unknown>;
    const id = '2026-12-15_100000_a__ptp';
    const cid = '0b5e2d4a-1c3f-4a6b-9d8e-7f6a5b4c3d2e';
    for (const input of [{ outDir: '/tmp/x' }, { outDir: '/tmp/x', collectorName: 'A. B.', collectorIp: '203.0.113.9', proxy: '127.0.0.1:9050' }]) {
      const record = JSON.parse(new TextDecoder().decode(buildPrivateRecord(id, cid, input))) as unknown;
      assert.deepEqual(checkSchema(record, schema), []);
    }
  });
});
