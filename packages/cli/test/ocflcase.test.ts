/**
 * What: Tests for cases stored in OCFL 1.1: the storage root (versions,
 *   recovery after a stopped run, the full check), the case commands on it
 *   (take in, chain of custody through "<case>/<folder>", notes, removal,
 *   check, proof), search and report, moving an older case, and the way
 *   through encryption and back.
 * Why: The case is now kept in OCFL; nothing stored may ever change, every
 *   change made by someone else must show, and every command must work on
 *   the new storage as it did on folders.
 * Security/quality: Tampering with content, inventories and the storage
 *   root is tested; the bytes of earlier versions are compared before and
 *   after later steps.
 */
import { OWN_CONFIG_DIR } from './support/ownhome.ts';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readdir, readFile, rename, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join, relative } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { buildPdfDocumentInfo, evidenceForCapture, ocflObjectPath, type Capture } from '@print-to-pdf/core';
import { checkProof, initCase, addToCase } from '../src/case.ts';
import { checkAnyCase, readAnyCase } from '../src/caseops.ts';
import { addCustodyEvent, listCustody, stampMissing, writeReceipt, type LineStamper } from '../src/custody.ts';
import { addVersion, checkStorageRoot, initStorageRoot, readObject } from '../src/ocfl.ts';
import { checkOcflCase, importCapture, importLegacyCase, initOcflCase, materialiseCase, ocflRecordChainHead, ocflRemoveOrNote, proveOcfl, readOcflCase } from '../src/ocflcase.ts';
import { run } from '../src/run.ts';
import { loadCollection } from '../src/search.ts';
import { caseReportInput } from '../src/casereport.ts';
import { saveBundle } from '../src/writer.ts';

let root = '';
const t = (s: string) => new TextEncoder().encode(s);
const quiet = { out: () => undefined, err: () => undefined };

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-ocfl-'));
  process.env['PRINT_TO_PDF_CONFIG_DIR'] = join(root, 'cfg');
});
after(async () => {
  process.env['PRINT_TO_PDF_CONFIG_DIR'] = OWN_CONFIG_DIR;
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** Saves one capture with the real writer (test helper). */
async function capture(out: string, n: number): Promise<string> {
  await mkdir(out, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 15, 9, 0, n));
  const url = `https://example.com/${n}`;
  const c: Capture = {
    pdf: Uint8Array.of(1, 2, n), sha256: '', suggestedName: `p${n}.pdf`, baseName: `Seite${n}`, url, finalUrl: url,
    title: `Seite ${n} Hafen`, retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, n), notes: [],
    docInfo: buildPdfDocumentInfo({ url, title: `Seite ${n}`, retrievedAt: date, offsetMinutes: 60 }),
    articleBody: `Bericht ${n} über den Hafen Nord.`,
  };
  return (await saveBundle(out, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } })).folder;
}

/** SHA-256 of every file below a folder (to show stored bytes never change). */
async function hashes(folder: string): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  for (const e of await readdir(folder, { withFileTypes: true, recursive: true })) {
    if (!e.isFile()) continue;
    const full = join(e.parentPath, e.name);
    out.set(relative(folder, full), createHash('sha256').update(await readFile(full)).digest('hex'));
  }
  return out;
}

/** A stamper that answers with a fixed token (no network; not a real stamp). */
const fakeStamp: LineStamper = async () => ({ response: t('not-a-real-stamp'), genTime: new Date() });

describe('OCFL storage root', () => {
  it('finishes a version whose root inventory was not yet replaced', async () => {
    const base = join(root, 'stopped');
    await initStorageRoot(join(base, 'ocfl'));
    const id = 'urn:uuid:11111111-2222-4333-8444-555555555555';
    await addVersion(join(base, 'ocfl'), id, new Map([['a.txt', t('a')]]), new Date(), join(base, '.st'));
    await addVersion(join(base, 'ocfl'), id, new Map([['b.txt', t('b')]]), new Date(), join(base, '.st'));
    const folder = join(base, 'ocfl', ...(await ocflObjectPath(id)).split('/'));
    // As if the run stopped after moving v2 in: the root still says v1.
    await writeFile(join(folder, 'inventory.json'), await readFile(join(folder, 'v1', 'inventory.json')));
    await writeFile(join(folder, 'inventory.json.sha256'), await readFile(join(folder, 'v1', 'inventory.json.sha256')));
    // Readers take the whole new version, the check reports the leftover, and
    // both change nothing; a writer finishes it.
    const untouched = await hashes(base);
    assert.equal((await readObject(join(base, 'ocfl'), id, join(base, '.st')))?.head, 'v2');
    assert.match((await checkStorageRoot(join(base, 'ocfl'))).problems.join(), /v2: does not belong/u);
    assert.deepEqual(await hashes(base), untouched, 'readers change nothing');
    assert.equal((await readObject(join(base, 'ocfl'), id, join(base, '.st'), true))?.head, 'v2');
    assert.equal((await checkStorageRoot(join(base, 'ocfl'))).ok, true);
  });

  it('reports changed, extra, missing and linked files', async () => {
    const base = join(root, 'tampered');
    await initStorageRoot(join(base, 'ocfl'));
    const id = 'urn:uuid:21111111-2222-4333-8444-555555555555';
    await addVersion(join(base, 'ocfl'), id, new Map([['a.txt', t('a')], ['b.txt', t('b')]]), new Date(), join(base, '.st'));
    const folder = join(base, 'ocfl', ...(await ocflObjectPath(id)).split('/'));
    await writeFile(join(folder, 'v1', 'content', 'a.txt'), 'changed');
    await writeFile(join(folder, 'v1', 'content', 'extra.txt'), 'x');
    await rm(join(folder, 'v1', 'content', 'b.txt'));
    await symlink('/etc/hosts', join(folder, 'v1', 'content', 'link'));
    await writeFile(join(base, 'ocfl', 'stray.txt'), 'x');
    const check = await checkStorageRoot(join(base, 'ocfl'));
    const text = check.problems.join('\n');
    assert.equal(check.ok, false);
    for (const want of [/a\.txt changed/u, /extra\.txt not in the manifest/u, /b\.txt missing/u, /link: link/u, /stray\.txt: file outside any object/u]) assert.match(text, want);
  });
});

describe('OCFL storage root: nothing stored changes', () => {
  it('refuses a step built on an old head and a path that exists', async () => {
    const base = join(root, 'race');
    await initStorageRoot(join(base, 'ocfl'));
    const id = 'urn:uuid:31111111-2222-4333-8444-555555555555';
    await addVersion(join(base, 'ocfl'), id, new Map([['log/1.jsonl', t('a\n')]]), new Date(), join(base, '.st'), null);
    await assert.rejects(addVersion(join(base, 'ocfl'), id, new Map([['log/2.jsonl', t('b\n')]]), new Date(), join(base, '.st'), null), /changed while this step was prepared/u);
    await assert.rejects(addVersion(join(base, 'ocfl'), id, new Map([['log/1.jsonl', t('other\n')]]), new Date(), join(base, '.st')), /exists already/u);
    // Two runs at once: one wins, the other is refused, nothing is lost.
    const results = await Promise.allSettled([
      addVersion(join(base, 'ocfl'), id, new Map([['log/2.jsonl', t('A\n')]]), new Date(), join(base, '.st'), 'v1'),
      addVersion(join(base, 'ocfl'), id, new Map([['log/2.jsonl', t('B\n')]]), new Date(), join(base, '.st'), 'v1'),
    ]);
    assert.deepEqual(results.map((r) => r.status).sort(), ['fulfilled', 'rejected']);
    assert.equal((await checkStorageRoot(join(base, 'ocfl'))).ok, true);
  });

  it('finds a later version that rewrites or leaves out an earlier file', async () => {
    const base = join(root, 'rewrite');
    await initStorageRoot(join(base, 'ocfl'));
    const id = 'urn:uuid:41111111-2222-4333-8444-555555555555';
    await addVersion(join(base, 'ocfl'), id, new Map([['log/1.jsonl', t('a\n')], ['log/2.jsonl', t('b\n')]]), new Date(), join(base, '.st'));
    await addVersion(join(base, 'ocfl'), id, new Map([['log/3.jsonl', t('c\n')]]), new Date(), join(base, '.st'));
    // Hand-made v3 inventory: log/2 changed, log/1 left out (as an attacker
    // with write access could write it, sidecars and all).
    const folder = join(base, 'ocfl', ...(await ocflObjectPath(id)).split('/'));
    const inv = JSON.parse(await readFile(join(folder, 'inventory.json'), 'utf8')) as { head: string; manifest: Record<string, string[]>; versions: Record<string, { state: Record<string, string[]> }> };
    const d = createHash('sha256').update('evil\n').digest('hex');
    await mkdir(join(folder, 'v3', 'content', 'log'), { recursive: true });
    await writeFile(join(folder, 'v3', 'content', 'log', '2.jsonl'), 'evil\n');
    inv.manifest[d] = ['v3/content/log/2.jsonl'];
    const v2 = inv.versions['v2'] as { state: Record<string, string[]> };
    const state: Record<string, string[]> = {};
    for (const [k, paths] of Object.entries(v2.state)) {
      const kept = paths.filter((p) => p !== 'log/1.jsonl' && p !== 'log/2.jsonl');
      if (kept.length > 0) state[k] = kept;
    }
    state[d] = ['log/2.jsonl'];
    inv.versions['v3'] = { ...v2, state };
    inv.head = 'v3';
    const text = `${JSON.stringify(inv, null, 2)}\n`;
    const side = `${createHash('sha256').update(text).digest('hex')} inventory.json\n`;
    for (const f of [folder, join(folder, 'v3')]) {
      await writeFile(join(f, 'inventory.json'), text);
      await writeFile(join(f, 'inventory.json.sha256'), side);
    }
    const problems = (await checkStorageRoot(join(base, 'ocfl'))).problems.join('\n');
    assert.match(problems, /v3: log\/2\.jsonl changed/u);
    assert.match(problems, /v3: log\/1\.jsonl left out/u);
  });
});

describe('case stored in OCFL', () => {
  const dir = () => join(root, 'akte');
  let folder = '';

  it('takes captures in, keeps their chains and never changes stored bytes', async () => {
    const made = await initOcflCase(dir(), { title: 'Hafen Nord' });
    assert.ok((await stat(join(dir(), 'AKTE.txt'))).isFile());
    const first = await capture(join(root, 'loose'), 1);
    folder = basename(first);
    const taken = await importCapture(dir(), first, { copied: true });
    assert.equal(taken.event.action, 'added');
    assert.equal(taken.event.custodyHead?.seq, 2, 'the chain was continued with "copied"');
    await assert.rejects(importCapture(dir(), first, { copied: true }), (e: unknown) => (e as { reason?: string }).reason === 'duplicate');
    const before = await hashes(join(dir(), 'ocfl'));
    // Custody through "<case>/<folder>", as for a capture next to its chain.
    const hand = await addCustodyEvent(join(dir(), folder), { action: 'handed-over', target: 'Kanzlei' }, new Date(), fakeStamp, ocflRecordChainHead);
    assert.equal(hand.event.seq, 3);
    assert.equal(hand.caseEvent?.seq, 3);
    assert.equal(hand.stampFailed, undefined);
    const listed = await listCustody(join(dir(), folder));
    assert.deepEqual(listed.open, [3]);
    assert.equal(listed.rows[2]?.stamps, 1);
    const receipt = await writeReceipt(join(root, 'receipt.json'), join(dir(), folder), 3);
    assert.equal(receipt.timestamps.length, 1);
    const late = await stampMissing(join(dir(), folder), fakeStamp);
    assert.deepEqual(late.stamped, [1, 2]);
    await ocflRemoveOrNote(dir(), 'note', { note: 'geprüft' });
    // Earlier bytes are all still there, unchanged.
    const now = await hashes(join(dir(), 'ocfl'));
    for (const [file, digest] of before) {
      if (/inventory\.json(\.sha256)?$/u.test(file) && file.split('/').length <= 5) continue;
      assert.equal(now.get(file), digest, file);
    }
    assert.equal((await readOcflCase(dir())).store.info.caseId, made.caseId);
  });

  it('checks the whole case and finds changes made by someone else', async () => {
    const good = await checkOcflCase(dir());
    // The fake stamps do not verify; everything else must hold.
    assert.equal(good.storage?.problems.length, 0);
    assert.deepEqual([good.missing, good.unlisted, good.changed, good.custodyMismatch ?? []], [[], [], [], []]);
    assert.equal(good.members, 1);
    // An object put in by someone else shows as not taken in.
    const store = (await readOcflCase(dir())).store;
    await store.commitCapture('99999999-2222-4333-8444-555555555555', new Map([['x__ptp/manifest.json', t('{}')]]), new Date());
    assert.deepEqual((await checkOcflCase(dir())).unlisted, ['urn:uuid:99999999-2222-4333-8444-555555555555']);
  });

  it('proves membership, searches and reports from the storage', async () => {
    const proof = await proveOcfl(dir(), folder, 2);
    assert.equal((await checkProof(proof)).ok, true);
    const collection = await loadCollection([dir()]);
    assert.equal(collection.kind, 'case');
    assert.equal(collection.captures.length, 1);
    const input = await caseReportInput(dir(), { locale: 'en' });
    assert.equal(input.captures.length, 1);
    assert.equal(input.events.length, (await readAnyCase(dir())).events.length);
  });

  it('reports files this tool does not write, and reads members only as taken in', async () => {
    // A case of its own: the planted file stays (nothing is ever removed),
    // and writing into that case is refused from then on.
    const own = join(root, 'planted');
    await initOcflCase(own, {});
    await importCapture(own, await capture(join(root, 'loose-planted'), 8), { copied: false });
    const store = (await readOcflCase(own)).store;
    const state = await readOcflCase(own);
    const member = state.members[0] as NonNullable<(typeof state.members)[0]>;
    await store.commitCapture(member.captureId, new Map([[`${member.folder}/sub/evil.pdf`, t('x')]]), new Date());
    const check = await checkOcflCase(own);
    assert.match(check.storage?.problems.join('\n') ?? '', /not a file this tool writes: .*sub\/evil\.pdf/u);
    await assert.rejects(store.commitLog(new Map([['log/1.jsonl.orig', t('x')]]), new Date()), /not a case log file/u);
    await assert.rejects(store.captureSource({ ...member, manifestSha256: 'a'.repeat(64) }), /manifest differs/u);
  });

  it('removes a capture by the log only; its object stays', async () => {
    await ocflRemoveOrNote(dir(), 'removed', { which: folder, note: 'doppelt' });
    const state = await readAnyCase(dir());
    assert.equal(state.members.length, 0);
    const check = await checkOcflCase(dir());
    assert.equal(check.missing.length, 0);
    const removedId = (await readOcflCase(dir())).events[1]?.captureId as string;
    assert.ok(!check.unlisted.some((u) => u.includes(removedId)), 'a removed capture is not "unlisted"');
  });
});

describe('older cases and encryption', () => {
  it('moves an older case, refuses to extend it, and keeps it unchanged', async () => {
    const old = join(root, 'old');
    await initCase(old, { title: 'Alt' });
    await addToCase(old, await capture(join(root, 'loose-old'), 2));
    const before = await hashes(old);
    const lines: string[] = [];
    const io = { out: (s: string) => lines.push(s), err: (s: string) => lines.push(s) };
    assert.equal(await run(['case', 'note', old, '--note', 'x', '--no-timestamp', '--lang', 'en'], {}, io), 2);
    assert.equal(await run(['case', 'migrate', old, join(root, 'new'), '--lang', 'en'], {}, io), 0, lines.join('\n'));
    assert.deepEqual(await hashes(old), before);
    const moved = await checkAnyCase(join(root, 'new'));
    assert.equal(moved.ok, true, JSON.stringify(moved));
    assert.equal(moved.members, 1);
    assert.equal(moved.events, 3, 'the move is recorded as a note');
  });

  it('takes a capture in again after a run stopped between storing and the log line', async () => {
    const d = join(root, 'stopped-add');
    await initOcflCase(d, {});
    const cap = await capture(join(root, 'loose-stop'), 5);
    const state = await readOcflCase(d);
    const manifest = JSON.parse(await readFile(join(cap, 'manifest.json'), 'utf8')) as { captureId: string };
    const name = basename(cap);
    const files = new Map<string, Uint8Array>();
    for (const f of await readdir(cap)) files.set(`${name}/${f}`, new Uint8Array(await readFile(join(cap, f))));
    await state.store.commitCapture(manifest.captureId, files, new Date(), null);
    assert.equal((await checkOcflCase(d)).unlisted.length, 1);
    const again = await importCapture(d, cap, { copied: true });
    assert.equal(again.event.action, 'added');
    const check = await checkOcflCase(d);
    assert.deepEqual([check.unlisted, check.missing, check.changed], [[], [], []]);
  });

  it('moves a signed case whose last line is a key-holder line, and it stays signed', async () => {
    const { createDevice, unlockDevice } = await import('../src/device.ts');
    const { caseDevice } = await import('../src/case.ts');
    const env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg-sign') };
    await createDevice('geraete-passwort-123', env);
    const key = await unlockDevice('geraete-passwort-123', env);
    const { deviceFingerprint } = await import('../src/device.ts');
    const old = join(root, 'old-signed');
    await initCase(old, { signingPassphrase: 'signatur-passwort-456' });
    await caseDevice(old, 'add', { passphrase: 'signatur-passwort-456', record: key.record, confirm: deviceFingerprint(key.record), env });
    const moved = join(root, 'new-signed');
    await importLegacyCase(old, moved, { signingPassphrase: 'signatur-passwort-456', note: 'moved', env });
    const check = await checkOcflCase(moved);
    assert.deepEqual(check.signatures?.problems, []);
    assert.equal(check.signatures?.unsignedAfter, 0);
    assert.equal(check.ok, true, JSON.stringify(check));
  });

  it('encrypts a case stored in OCFL and opens it into a case stored in OCFL', async () => {
    const plain = join(root, 'enc-src');
    await initOcflCase(plain, { title: 'Geheim' });
    await importCapture(plain, await capture(join(root, 'loose-enc'), 3), { copied: true });
    const env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg'), PP: 'burst swarm slender curve ability various' };
    const lines: string[] = [];
    const io = { out: (s: string) => lines.push(s), err: (s: string) => lines.push(s) };
    assert.equal(await run(['case', 'encrypt', plain, join(root, 'enc'), '--passphrase', 'env:PP', '--no-timestamp', '--lang', 'en'], env, io), 0, lines.join('\n'));
    assert.equal(await run(['case', 'open', join(root, 'enc'), join(root, 'enc-open'), '--passphrase', 'env:PP', '--no-timestamp', '--lang', 'en'], env, io), 0, lines.join('\n'));
    const opened = await checkAnyCase(join(root, 'enc-open'));
    assert.equal(opened.storage?.problems.length, 0);
    assert.equal(opened.members, 1);
    assert.equal((await readAnyCase(join(root, 'enc-open'))).events.at(-1)?.action, 'opened-read');
    // No plain working copy is left behind next to the case.
    assert.deepEqual((await readdir(join(root, 'enc-open'))).filter((n) => !n.startsWith('.')).sort(), ['AKTE.txt', 'case.json', 'ocfl']);
    // The exchange layout can be written out again.
    await materialiseCase(join(root, 'enc-open'), join(root, 'enc-legacy'));
    assert.ok((await readdir(join(root, 'enc-legacy'))).includes('case-log.jsonl'));
    void quiet;
    void rename;
  });
});
