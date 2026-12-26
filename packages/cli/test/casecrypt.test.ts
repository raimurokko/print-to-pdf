/**
 * What: Tests for encrypted case files (format 2): symmetric data with key
 *   envelopes; checking the seal without any key; opening with an age key,
 *   a passphrase, the case key, or k of n shares (sealed to holders or
 *   plain, variants A and B); Classic McEliece and "pq+mce" envelopes; and
 *   adding captures without any key that opens the case.
 * Why: An encrypted case must reveal nothing readable, stay provably
 *   complete without a key, open only with what the person chose, and
 *   resist a break of lattice cryptography when "pq+mce" or the symmetric
 *   path is used.
 * Security/quality: Looks for titles, addresses and folder names in every
 *   byte; refuses old keys, weak passphrases, wrong keys, false shares and
 *   any change. The McEliece part runs only where libmceliece is installed
 *   (PRINT_TO_PDF_MCELIECE_DIR) and is reported as skipped otherwise.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { generateHybridIdentity, generateIdentity, identityToRecipient } from 'age-encryption';
import { buildPdfDocumentInfo, CASE_STAMP_FOLDER, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { addToCase, initCase } from '../src/case.ts';
import { appendToEncryptedCase, checkSeal, CryptError, encryptCase, finishInterrupted, isEncryptedCase, openCase, rekeyCase, resealCase, destroyCase, signCase } from '../src/casecrypt.ts';
import { newSigningKey, pinAt, readPin, signState, stampHashes, statementOf, writePin } from '../src/casesign.ts';
import { createHash, randomUUID } from 'node:crypto';
import { fileKeyOf, KeyError, lockFile, lockWithKey, makeKeyFiles, openWithKey, parseRecipient, parseSecret, type Envelope, type PublicRecipient } from '../src/casekeys.ts';
import { buildZip, caseRoot } from '@print-to-pdf/core';
import { run } from '../src/run.ts';
import { saveBundle } from '../src/writer.ts';
import { checkSchema } from '../../core/test/schema-check.ts';

let root = '';
// The work folder exists before any test, so a test run on its own never
// writes into the repository.
before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-crypt-'));
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

const TITLE = 'Hafen Nord Geheimrecherche';
const MCE = process.env['PRINT_TO_PDF_MCELIECE_DIR'];

/** A post-quantum age key pair as a recipient (test helper). */
async function pqPair(): Promise<{ identity: string; recipient: PublicRecipient }> {
  const identity = await generateHybridIdentity();
  return { identity, recipient: parseRecipient(await identityToRecipient(identity)) };
}

/** Saves one capture with the real writer (test helper). */
async function capture(out: string, n: number): Promise<string> {
  await mkdir(out, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 13, 9, 0, n));
  const url = `https://secret-source.example/${n}`;
  const c: Capture = {
    pdf: Uint8Array.of(1, 2, n), sha256: '', suggestedName: `p${n}.pdf`, baseName: `Quelle${n}`, url, finalUrl: url,
    title: `Quelle ${n}`, retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, n), notes: [],
    docInfo: buildPdfDocumentInfo({ url, title: `Quelle ${n}`, retrievedAt: date, offsetMinutes: 60 }),
  };
  return (await saveBundle(out, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } })).folder;
}

/** A plain case with two captures (test helper). */
async function plainCase(): Promise<string> {
  if (root === '') root = await mkdtemp(join(tmpdir(), 'ptp-crypt-'));
  const base = await mkdtemp(join(root, 'plain-'));
  const dir = join(base, 'case');
  await initCase(dir, { title: TITLE });
  for (const n of [1, 2]) await addToCase(dir, await capture(join(base, 'loose'), n), { note: 'from the harbour team' });
  return dir;
}

/** Every byte of every file below a folder (test helper). */
async function allBytes(dir: string): Promise<string> {
  let out = '';
  for (const name of await readdir(dir, { recursive: true })) {
    const full = join(dir, name);
    if ((await stat(full)).isFile()) out += (await readFile(full)).toString('latin1');
  }
  return out;
}

/** What a holder does: open their sealed share with their own key. */
async function holderShare(locked: string, index: number, identity: string): Promise<string> {
  const envelope = JSON.parse(await readFile(join(locked, 'keys', `shares__${index}.age.json`), 'utf8')) as Envelope;
  const fileKey = await fileKeyOf(envelope, { pqIdentities: [identity] });
  assert.ok(fileKey !== undefined);
  return new TextDecoder().decode(await openWithKey(new Uint8Array(await readFile(join(locked, 'shares', `${index}.age`))), fileKey));
}

/** Appends a forged seal line with a correct hash chain (test helper). */
function forgeLine(lines: readonly string[], patch: Record<string, unknown>): string {
  const last = JSON.parse(lines[lines.length - 1] as string) as Record<string, unknown>;
  const body: Record<string, unknown> = { ...last, ...patch, seq: lines.length + 1, prev: createHash('sha256').update(lines[lines.length - 1] as string).digest('hex') };
  delete body['sha256'];
  return JSON.stringify({ ...body, sha256: createHash('sha256').update(JSON.stringify(body)).digest('hex') });
}

/** Turns a case into one as made before signatures existed (test helper). */
async function makeOld(dir: string, passphrase?: string): Promise<void> {
  // The case's own key held only the bare secret before signatures existed.
  let ownHash: string | undefined;
  if (passphrase !== undefined) {
    const caseKey = new TextDecoder().decode(await openWithKey(new Uint8Array(await readFile(join(dir, 'casekey', 'passphrase.age'))), passphrase));
    const own = JSON.parse(new TextDecoder().decode(await openWithKey(new Uint8Array(await readFile(join(dir, 'casekey', 'case-recipient.age'))), caseKey))) as { secret: string };
    const bare = await lockWithKey(new TextEncoder().encode(own.secret), caseKey, true);
    await writeFile(join(dir, 'casekey', 'case-recipient.age'), bare);
    ownHash = createHash('sha256').update(bare).digest('hex');
  }
  const info = JSON.parse(await readFile(join(dir, 'case.json'), 'utf8')) as { encrypted: Record<string, unknown> };
  delete info.encrypted['signing'];
  await writeFile(join(dir, 'case.json'), `${JSON.stringify(info, null, 2)}\n`);
  await rm(join(dir, 'signatures'), { recursive: true, force: true });
  await rm(join(dir, 'casekey', 'signing.age'), { force: true });
  await rm(join(dir, 'keys', 'casekey__signing.age.json'), { force: true });
  const out: string[] = [];
  for (const line of (await readFile(join(dir, 'seal.jsonl'), 'utf8')).split('\n').filter((l) => l !== '')) {
    const body = JSON.parse(line) as Record<string, unknown> & { files?: Record<string, string> };
    delete body['sha256'];
    if (body.files !== undefined) body.files = Object.fromEntries(Object.entries(body.files).filter(([n]) => !n.includes('signing')).map(([n, h]) => [n, n === 'casekey/case-recipient.age' && ownHash !== undefined ? ownHash : h]));
    body['prev'] = out.length === 0 ? null : createHash('sha256').update(out[out.length - 1] as string).digest('hex');
    out.push(JSON.stringify({ ...body, sha256: createHash('sha256').update(JSON.stringify(body)).digest('hex') }));
  }
  await writeFile(join(dir, 'seal.jsonl'), `${out.join('\n')}\n`);
}

describe('encrypted case files (format 2)', () => {
  it('locks everything readable, checks without a key and opens with the key', async () => {
    const plain = await plainCase();
    const me = await pqPair();
    const locked = join(root, 'locked');
    const made = await encryptCase(plain, locked, { recipients: [me.recipient] });
    assert.equal(await isEncryptedCase(locked), true);
    const bytes = await allBytes(locked);
    for (const secret of [TITLE, 'secret-source.example', 'Quelle', 'harbour team', '__ptp']) assert.ok(!bytes.includes(secret), `leaks ${secret}`);
    const seal = await checkSeal(locked);
    assert.equal(seal.ok, true, seal.problem);
    assert.equal(seal.root, made.root);
    const schema = async (n: string): Promise<Record<string, unknown>> => JSON.parse(await readFile(new URL(`../../../schema/${n}`, import.meta.url), 'utf8')) as Record<string, unknown>;
    assert.deepEqual(checkSchema(JSON.parse(await readFile(join(locked, 'case.json'), 'utf8')), await schema('case-v1.schema.json')), []);
    assert.deepEqual(checkSchema(JSON.parse(await readFile(join(locked, 'keys', 'log.age.json'), 'utf8')), await schema('case-file-keys-v1.schema.json')), []);
    for (const line of (await readFile(join(locked, 'seal.jsonl'), 'utf8')).split('\n').filter((l) => l !== '')) assert.deepEqual(checkSchema(JSON.parse(line), await schema('case-seal-v1.schema.json')), []);
    assert.deepEqual(await openCase(locked, join(root, 'opened'), { identities: [me.identity] }), { members: 2, root: made.root });
    assert.match(await readFile(join(root, 'opened', 'case.json'), 'utf8'), new RegExp(TITLE, 'u'));
    await assert.rejects(openCase(locked, join(root, 'wrong'), { identities: [(await pqPair()).identity] }), (e: unknown) => e instanceof CryptError && e.reason === 'wrong-key');
  });

  it('refuses old keys and weak passphrases; a passphrase opens the symmetric case key', async () => {
    const plain = await plainCase();
    assert.throws(() => parseRecipient('x'), KeyError);
    const legacy = await identityToRecipient(await generateIdentity());
    assert.throws(() => parseRecipient(legacy), KeyError);
    await assert.rejects(encryptCase(plain, join(root, 'x2'), { recipients: [], passphrase: 'short' }), (e: unknown) => e instanceof CryptError && e.reason === 'weak-passphrase');
    const pass = 'burst swarm slender curve ability various';
    const locked = join(root, 'locked-pass');
    await encryptCase(plain, locked, { recipients: [], passphrase: pass });
    assert.equal((await openCase(locked, join(root, 'opened-pass'), { passphrase: pass })).members, 2);
    await assert.rejects(openCase(locked, join(root, 'opened-pass-2'), { passphrase: `${pass} wrong` }), (e: unknown) => e instanceof CryptError && e.reason === 'wrong-key');
  });

  it('opens with k of n shares sealed to holders or handed over in plain form (variants A and B)', async () => {
    const holders = await Promise.all([1, 2].map(pqPair));
    const personal = await pqPair();
    const plainA = await plainCase();
    const a = join(root, 'locked-a');
    const out = join(root, 'paper-shares');
    const made = await encryptCase(plainA, a, { recipients: [personal.recipient], shares: { k: 2, holders: holders.map((h) => h.recipient), plainCount: 1, plainOut: out, variant: 'A' } });
    assert.equal(made.plainShares?.length, 1);
    const paperFile = made.plainShares?.[0] as string;
    if (process.platform !== 'win32') assert.equal((await stat(paperFile)).mode & 0o777, 0o600);
    const paper = await readFile(paperFile, 'utf8');
    assert.equal((await openCase(a, join(root, 'open-a1'), { identities: [personal.identity] })).members, 2);
    // One holder plus the paper share: the paper part needs no public-key method.
    assert.equal((await openCase(a, join(root, 'open-a2'), { shares: [await holderShare(a, 1, (holders[0] as { identity: string }).identity), paper] })).members, 2);
    await assert.rejects(openCase(a, join(root, 'open-a3'), { shares: [paper] }), (e: unknown) => e instanceof CryptError && e.reason === 'bad-share');
    const plainB = await plainCase();
    await assert.rejects(encryptCase(plainB, join(root, 'b-bad'), { recipients: [personal.recipient], shares: { k: 2, holders: holders.map((h) => h.recipient), variant: 'B' } }), (e: unknown) => e instanceof CryptError && e.reason === 'no-key');
    const b = join(root, 'locked-b');
    await encryptCase(plainB, b, { recipients: [], shares: { k: 2, holders: holders.map((h) => h.recipient), variant: 'B' } });
    const s1 = await holderShare(b, 1, (holders[0] as { identity: string }).identity);
    const s2 = await holderShare(b, 2, (holders[1] as { identity: string }).identity);
    assert.equal((await openCase(b, join(root, 'open-b'), { shares: [s1, s2] })).members, 2);
    await assert.rejects(openCase(b, join(root, 'open-b2'), { shares: [paper, s2] }), (e: unknown) => e instanceof CryptError && e.reason === 'bad-share');
  });

  it('finds any change to the locked files or the seal', async () => {
    const plain = await plainCase();
    const me = await pqPair();
    const locked = join(root, 'locked-t');
    await encryptCase(plain, locked, { recipients: [me.recipient] });
    const item = join(locked, 'items', (await readdir(join(locked, 'items')))[0] as string);
    const good = await readFile(item);
    const bad = Buffer.from(good);
    bad[bad.length - 5] = (bad[bad.length - 5] ?? 0) ^ 1;
    await writeFile(item, bad);
    assert.match((await checkSeal(locked)).problem ?? '', /missing or changed/u);
    await assert.rejects(openCase(locked, join(root, 'open-t'), { identities: [me.identity] }), (e: unknown) => e instanceof CryptError && e.reason === 'broken');
    await writeFile(item, good);
    const seal = join(locked, 'seal.jsonl');
    const text = await readFile(seal, 'utf8');
    await writeFile(seal, text.replace('"members":2', '"members":3'));
    assert.equal((await checkSeal(locked)).ok, false);
    await writeFile(seal, text);
    assert.equal((await checkSeal(locked)).ok, true);
  });

  it('adds captures without any key that opens the case', async () => {
    const plain = await plainCase();
    const me = await pqPair();
    const locked = join(root, 'locked-append');
    const made = await encryptCase(plain, locked, { recipients: [me.recipient], passphrase: 'long enough passphrase for the case key' });
    const added = await appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'extra-')), 3), {});
    assert.equal(added.event.members, made.members + 1);
    assert.ok(!(await allBytes(locked)).includes('Quelle 3'), 'the new capture is locked');
    assert.equal((await checkSeal(locked)).members, 3);
    assert.deepEqual(await openCase(locked, join(root, 'open-append'), { identities: [me.identity] }), { members: 3, root: added.event.root });
    // The case key (here through the passphrase) also opens captures added without it.
    assert.deepEqual(await openCase(locked, join(root, 'open-append-pass'), { passphrase: 'long enough passphrase for the case key' }), { members: 3, root: added.event.root });
  });

  it('keeps role, chain head and every authority\'s stamp of captures added without a key', async () => {
    const plain = await plainCase();
    const me = await pqPair();
    const locked = join(root, 'locked-stamps');
    await encryptCase(plain, locked, { recipients: [me.recipient] });
    const stamp = async () => ({ response: Uint8Array.of(1), genTime: new Date(), extra: [Uint8Array.of(2), Uint8Array.of(3)] });
    const added = await appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'stamped-')), 4), { actor: 'Kim', performerRole: 'investigator', stamp });
    assert.equal(added.event.performerRole, 'investigator');
    assert.ok(added.event.custodyHead !== undefined, 'the event names the head of the capture\'s chain');
    // The stamps here are placeholders, so only their count is checked; the
    // extra stamps sit next to the main one and are part of the signed set.
    const sealCheck = await checkSeal(locked);
    assert.equal(sealCheck.problem, undefined, JSON.stringify(sealCheck));
    assert.equal(sealCheck.stamps.invalid, 1);
    const seq = added.event.seq;
    assert.deepEqual((await readdir(join(locked, 'seal-stamps'))).filter((n) => n.startsWith(`${seq}.`)).sort(), [`${seq}.2.tsr`, `${seq}.3.tsr`, `${seq}.tsr`]);
    assert.ok((await stampHashes(locked)).some((x) => x.file === `seal-stamps/${seq}.2.tsr`));
    // A further stamp for an event that does not exist means lines were cut off.
    await writeFile(join(locked, 'seal-stamps', '99.2.tsr'), 'x');
    assert.match((await checkSeal(locked)).problem ?? '', /missing seal line/u);
    await rm(join(locked, 'seal-stamps', '99.2.tsr'));
    // Opening carries further stamps over into the plain case.
    const other = join(root, 'locked-stamps-open');
    await encryptCase(await plainCase(), other, { recipients: [me.recipient] });
    const plainAdd = await appendToEncryptedCase(other, await capture(await mkdtemp(join(root, 'stamped-open-')), 5), {});
    await mkdir(join(other, 'seal-stamps'), { recursive: true });
    await writeFile(join(other, 'seal-stamps', `${plainAdd.event.seq}.2.tsr`), Uint8Array.of(0x30, 2));
    const opened = join(root, 'open-stamps');
    await openCase(other, opened, { identities: [me.identity] });
    assert.ok(await stat(join(opened, CASE_STAMP_FOLDER, `${plainAdd.event.seq}.2.tsr`)).then(() => true, () => false));
  });

  it('reseals captures added without a key, so the case key alone opens them', async () => {
    const plain = await plainCase();
    const me = await pqPair();
    const pass = 'long enough passphrase for the case key';
    const locked = join(root, 'locked-reseal');
    await encryptCase(plain, locked, { recipients: [me.recipient], passphrase: pass });
    await appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'reseal-extra-')), 5), {});
    const itemEnvelopes = async (): Promise<Envelope[]> => Promise.all((await readdir(join(locked, 'keys'))).filter((n) => n.startsWith('items__') || n.startsWith('log__')).map(async (n) => JSON.parse(await readFile(join(locked, 'keys', n), 'utf8')) as Envelope));
    assert.ok((await itemEnvelopes()).some((e) => e.caseKey === undefined), 'appended files lack the case key at first');
    await assert.rejects(resealCase(locked, { identities: [me.identity] }), (e: unknown) => e instanceof CryptError && e.reason === 'no-key');
    const r = await resealCase(locked, { passphrase: pass });
    assert.equal(r.resealed, 2);
    assert.ok((await itemEnvelopes()).every((e) => e.caseKey !== undefined));
    const seal = await checkSeal(locked);
    assert.equal(seal.ok, true, seal.problem);
    assert.match(await readFile(join(locked, 'seal.jsonl'), 'utf8'), /"reason":"resealed"/u);
    assert.equal((await resealCase(locked, { passphrase: pass })).resealed, 0);
    assert.equal((await openCase(locked, join(root, 'open-resealed'), { passphrase: pass })).members, 3);
  });

  it('takes the selector list along encrypted, restores it privately and keeps it through rekey', async () => {
    const plain = await plainCase();
    const caseId = (JSON.parse(await readFile(join(plain, 'case.json'), 'utf8')) as { caseId: string }).caseId;
    const list = `${JSON.stringify({ schema: 'print-to-pdf/case-selectors', schemaVersion: 1, caseId, selectors: [{ value: 'secret-target.example', kind: 'domain', addedAt: '2026-12-14T10:00:00+01:00' }] }, null, 2)}\n`;
    await writeFile(join(plain, 'selectors.json'), list, { mode: 0o600 });
    const me = await pqPair();
    const next = await pqPair();
    const locked = join(root, 'locked-selectors');
    const made = await encryptCase(plain, locked, { recipients: [me.recipient] });
    assert.ok(!(await allBytes(locked)).includes('secret-target'), 'the list is not readable without a key');
    const seal = await checkSeal(locked);
    assert.equal(seal.ok, true, seal.problem);
    const opened = join(root, 'opened-selectors');
    await openCase(locked, opened, { identities: [me.identity] });
    assert.equal(await readFile(join(opened, 'selectors.json'), 'utf8'), list);
    if (process.platform !== 'win32') assert.equal((await stat(join(opened, 'selectors.json'))).mode & 0o777, 0o600);
    await rekeyCase(locked, join(root, 'locked-selectors-2'), { identities: [me.identity] }, { recipients: [next.recipient] }, undefined, process.env, made.fingerprint);
    await openCase(join(root, 'locked-selectors-2'), join(root, 'opened-selectors-2'), { identities: [next.identity] });
    assert.equal(await readFile(join(root, 'opened-selectors-2', 'selectors.json'), 'utf8'), list);
    // A list of another case is not taken along silently.
    const other = await plainCase();
    await writeFile(join(other, 'selectors.json'), list);
    await assert.rejects(encryptCase(other, join(root, 'locked-selectors-other'), { recipients: [me.recipient] }), (e: unknown) => e instanceof CryptError && e.reason === 'broken');
  });

  it('rekeys a case to new recipients, keeping its log and root', async () => {
    // What: Points the system temporary folder at a folder of this test
    //   while the case is rekeyed, and restores it afterwards.
    // Why: Rekeying stages the plain case in the temporary folder; the
    //   check below must see only this test's staging folders. Other test
    //   processes running at the same time (another test run, another
    //   checkout) use the shared folder too and made this check fail now
    //   and then.
    // Security/quality: The check that no plain copy is left stays as
    //   strict as before, just limited to folders this test can create.
    const ownTmp = join(root, 'tmp-rekey');
    await mkdir(ownTmp, { recursive: true });
    const saved = { TMPDIR: process.env.TMPDIR, TMP: process.env.TMP, TEMP: process.env.TEMP };
    for (const name of ['TMPDIR', 'TMP', 'TEMP'] as const) process.env[name] = ownTmp;
    try {
      await rekeyChecks(ownTmp);
    } finally {
      for (const [name, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  });

  /** The body of the rekey test; `ownTmp` is the temporary folder it uses. */
  async function rekeyChecks(ownTmp: string): Promise<void> {
    assert.equal(tmpdir(), ownTmp);
    const plain = await plainCase();
    const oldKey = await pqPair();
    const newKey = await pqPair();
    const locked = join(root, 'locked-old');
    const made = await encryptCase(plain, locked, { recipients: [oldKey.recipient] });
    // With a personal key only, the fingerprint anchors the signing key.
    await assert.rejects(rekeyCase(locked, join(root, 'locked-new-unanchored'), { identities: [oldKey.identity] }, { recipients: [newKey.recipient] }), (e: unknown) => e instanceof CryptError && e.reason === 'not-anchored');
    const moved = await rekeyCase(locked, join(root, 'locked-new'), { identities: [oldKey.identity] }, { recipients: [newKey.recipient] }, undefined, process.env, made.fingerprint);
    assert.equal(moved.root, made.root);
    assert.equal(moved.caseId, made.caseId);
    assert.equal((await openCase(join(root, 'locked-new'), join(root, 'open-new'), { identities: [newKey.identity] })).members, 2);
    await assert.rejects(openCase(join(root, 'locked-new'), join(root, 'open-new-old'), { identities: [oldKey.identity] }), (e: unknown) => e instanceof CryptError && e.reason === 'wrong-key');
    assert.equal((await checkSeal(locked)).ok, true, 'the old case is left as it is');
    assert.deepEqual(await readdir(ownTmp).then((n) => n.filter((x) => x.startsWith('ptp-rekey-'))), [], 'no plain staging folder is left');
  }

  it('destroys a case by destroying its keys: nobody can open it, the seal records it', async () => {
    const plain = await plainCase();
    const me = await pqPair();
    const pass = 'long enough passphrase for the case key';
    const locked = join(root, 'locked-destroy');
    const made = await encryptCase(plain, locked, { recipients: [me.recipient], passphrase: pass });
    await assert.rejects(destroyCase(locked, { identities: [me.identity] }, { confirm: 'wrong' }), (e: unknown) => e instanceof CryptError && e.reason === 'not-confirmed');
    await assert.rejects(destroyCase(locked, { identities: [(await pqPair()).identity] }, { confirm: made.caseId }), (e: unknown) => e instanceof CryptError && e.reason === 'wrong-key');
    const r = await destroyCase(locked, { identities: [me.identity] }, { confirm: made.caseId, note: 'retention period over', fingerprint: made.fingerprint });
    assert.ok(r.destroyed >= 4);
    for (const gone of ['keys', 'casekey', 'shares']) assert.equal(await stat(join(locked, gone)).then(() => true, () => false), false, gone);
    const seal = await checkSeal(locked);
    assert.equal(seal.ok, true, seal.problem);
    assert.ok(seal.destroyed !== undefined);
    for (const keys of [{ identities: [me.identity] }, { passphrase: pass }]) {
      await assert.rejects(openCase(locked, join(root, `open-destroyed-${Object.keys(keys)[0]}`), keys), (e: unknown) => e instanceof CryptError && e.reason === 'destroyed');
    }
    await assert.rejects(resealCase(locked, { passphrase: pass }), (e: unknown) => e instanceof CryptError && e.reason === 'destroyed');
    await assert.rejects(appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'destroy-extra-')), 6), {}), (e: unknown) => e instanceof CryptError && e.reason === 'destroyed');
    // Keys that come back (any name), or a line after the destruction, break the seal.
    await mkdir(join(locked, 'keys'));
    await writeFile(join(locked, 'keys', 'items__new.age.json'), '{}');
    const back = await checkSeal(locked);
    assert.equal(back.ok, false);
    assert.equal(back.destroyed?.unfinished, true);
    // A second run finishes the job without any key.
    const again = await destroyCase(locked, {}, { confirm: made.caseId });
    assert.equal(again.resumed, true);
    assert.equal((await checkSeal(locked)).ok, true);
    // Cutting off the destruction line while its stamp file stays is noticed.
    await mkdir(join(locked, 'seal-stamps'), { recursive: true });
    await writeFile(join(locked, 'seal-stamps', 'seal-99.tsr'), 'x');
    assert.match((await checkSeal(locked)).problem ?? '', /missing seal line/u);
    await rm(join(locked, 'seal-stamps', 'seal-99.tsr'));
    const text = await readFile(join(locked, 'seal.jsonl'), 'utf8');
    await writeFile(join(locked, 'seal.jsonl'), text.replace(/"action":"destroyed"/u, '"action":"locked"'));
    assert.equal((await checkSeal(locked)).ok, false);
    await writeFile(join(locked, 'seal.jsonl'), text);
    const schema = JSON.parse(await readFile(new URL('../../../schema/case-seal-v1.schema.json', import.meta.url), 'utf8')) as Record<string, unknown>;
    for (const line of text.split('\n').filter((l) => l !== '')) assert.deepEqual(checkSchema(JSON.parse(line), schema), []);
  });

  it('needs k key shares to destroy a case that has shares', async () => {
    const holders = await Promise.all([1, 2].map(pqPair));
    const me = await pqPair();
    const locked = join(root, 'locked-destroy-a');
    const made = await encryptCase(await plainCase(), locked, { recipients: [me.recipient], shares: { k: 2, holders: holders.map((h) => h.recipient), plainCount: 1, plainOut: join(root, 'destroy-paper'), variant: 'A' } });
    await assert.rejects(destroyCase(locked, { identities: [me.identity] }, { confirm: made.caseId }), (e: unknown) => e instanceof CryptError && e.reason === 'needs-shares');
    const paper = await readFile(made.plainShares?.[0] as string, 'utf8');
    const s1 = await holderShare(locked, 1, (holders[0] as { identity: string }).identity);
    await assert.rejects(destroyCase(locked, { shares: [paper] }, { confirm: made.caseId }), (e: unknown) => e instanceof CryptError && e.reason === 'bad-share');
    // Self-made shares that agree with each other but not with the case are refused.
    const fake = await encryptCase(await plainCase(), join(root, 'locked-destroy-fake'), { recipients: [me.recipient], shares: { k: 2, holders: [], plainCount: 2, plainOut: join(root, 'destroy-fake-paper'), variant: 'A' } });
    const forged = await Promise.all((fake.plainShares ?? []).map(async (f) => (await readFile(f, 'utf8')).replaceAll(fake.caseId, made.caseId)));
    await assert.rejects(destroyCase(locked, { shares: forged }, { confirm: made.caseId }), (e: unknown) => e instanceof CryptError && (e.reason === 'wrong-key' || e.reason === 'bad-share'));
    assert.equal((await checkSeal(locked)).destroyed, undefined);
    // A plain working folder left by a failed capture stops the destruction.
    await mkdir(join(locked, '.work-test'));
    await assert.rejects(destroyCase(locked, { shares: [paper, paper] }, { confirm: made.caseId }), (e: unknown) => e instanceof CryptError && e.reason === 'work-left');
    await rm(join(locked, '.work-test'), { recursive: true });
    assert.ok((await destroyCase(locked, { shares: [s1, paper] }, { confirm: made.caseId })).destroyed > 0);
    await assert.rejects(openCase(locked, join(root, 'open-destroyed-a'), { identities: [me.identity] }), (e: unknown) => e instanceof CryptError && e.reason === 'destroyed');
  });

  it('keeps passphrase cases purely symmetric; reseal takes the own recipient out again', async () => {
    const pass = 'long enough passphrase for the case key';
    const locked = join(root, 'locked-symmetric');
    await encryptCase(await plainCase(), locked, { recipients: [], passphrase: pass });
    const envelopes = async (): Promise<Envelope[]> => Promise.all((await readdir(join(locked, 'keys'))).map(async (n) => JSON.parse(await readFile(join(locked, 'keys', n), 'utf8')) as Envelope));
    for (const e of await envelopes()) assert.deepEqual(e.recipients, [], e.file);
    await appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'sym-extra-')), 7), {});
    assert.ok((await envelopes()).some((e) => e.recipients.length > 0 && e.caseKey === undefined));
    await resealCase(locked, { passphrase: pass });
    for (const e of await envelopes()) {
      assert.deepEqual(e.recipients, [], e.file);
      assert.ok(e.caseKey !== undefined, e.file);
    }
    assert.equal((await openCase(locked, join(root, 'open-symmetric'), { passphrase: pass })).members, 3);
  });

  it('ignores planted files, reports them, and survives an interrupted capture', async () => {
    const me = await pqPair();
    const locked = join(root, 'locked-planted');
    await encryptCase(await plainCase(), locked, { recipients: [me.recipient] });
    // A planted item sealed to the public recipient, not listed in the seal.
    const zip = await buildZip([{ name: '2026-01-01_000000_x__ptp/forged.pdf', data: Uint8Array.of(9), deflate: false }], new Date(0));
    const planted = await lockFile('items/ffffffff-0000-4000-8000-000000000000.age', zip, { recipients: [me.recipient] });
    await writeFile(join(locked, 'items', 'ffffffff-0000-4000-8000-000000000000.age'), planted.cipher);
    await writeFile(join(locked, 'keys', 'items__ffffffff-0000-4000-8000-000000000000.age.json'), JSON.stringify(planted.envelope));
    const seal = await checkSeal(locked);
    assert.equal(seal.ok, true, seal.problem);
    assert.ok((seal.unlisted ?? []).includes('items/ffffffff-0000-4000-8000-000000000000.age'));
    const opened = join(root, 'open-planted');
    await openCase(locked, opened, { identities: [me.identity] });
    assert.ok(!(await allBytes(opened)).includes('forged'));
    // Windows has no Unix file modes; there the folder rights come from the system.
    if (process.platform !== 'win32') assert.equal((await stat(opened)).mode & 0o777, 0o700);
    // An append cut short before the seal: its files stay unlisted, the
    // case still opens, and the next capture goes through.
    const before = await readFile(join(locked, 'seal.jsonl'), 'utf8');
    await appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'cut-')), 8), {});
    await writeFile(join(locked, 'seal.jsonl'), before);
    assert.ok(((await checkSeal(locked)).unlisted ?? []).some((n) => n.startsWith('log/')));
    await openCase(locked, join(root, 'open-cut'), { identities: [me.identity] });
    await appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'after-cut-')), 9), {});
    assert.equal((await openCase(locked, join(root, 'open-after-cut'), { identities: [me.identity] })).members, 3);
    // A stamp file for an event that was cut off is noticed.
    await mkdir(join(locked, 'seal-stamps'), { recursive: true });
    await writeFile(join(locked, 'seal-stamps', '99.tsr'), 'x');
    assert.match((await checkSeal(locked)).problem ?? '', /missing seal line/u);
  });

  it('opens with holder keys, skips a damaged share and refuses a duplicate cleanly', async () => {
    const holders = await Promise.all([1, 2, 3].map(pqPair));
    const locked = join(root, 'locked-holders');
    await encryptCase(await plainCase(), locked, { recipients: [], shares: { k: 2, holders: holders.map((h) => h.recipient), variant: 'B' } });
    const ids = (hs: typeof holders): string[] => hs.map((h) => h.identity);
    assert.equal((await openCase(locked, join(root, 'open-holders'), { identities: ids([holders[0], holders[2]] as typeof holders) })).members, 2);
    await assert.rejects(openCase(locked, join(root, 'open-holders-one'), { identities: ids([holders[1]] as typeof holders) }));
    const paperCase = join(root, 'locked-paper');
    const made = await encryptCase(await plainCase(), paperCase, { recipients: [], shares: { k: 2, holders: [], plainCount: 3, plainOut: join(root, 'paper3'), variant: 'B' } });
    const [p1, p2, p3] = await Promise.all((made.plainShares ?? []).map((f) => readFile(f, 'utf8')));
    const damaged = (p2 as string).replace(/"share":"[^"]{4}/u, '"share":"AAAA');
    assert.equal((await openCase(paperCase, join(root, 'open-damaged'), { shares: [p1 as string, damaged, p3 as string] })).members, 2);
    const twice = (p1 as string).replace(/"index":1/u, '"index":3');
    await assert.rejects(openCase(paperCase, join(root, 'open-twice'), { shares: [p1 as string, twice] }), (e: unknown) => e instanceof CryptError && e.reason === 'bad-share');
  });

  it('never loses a capture when a reseal runs at the same time', async () => {
    const pass = 'long enough passphrase for the case key';
    const me = await pqPair();
    const locked = join(root, 'locked-race');
    await encryptCase(await plainCase(), locked, { recipients: [me.recipient], passphrase: pass });
    await appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'race-a-')), 10), {});
    const [reseal, append] = await Promise.allSettled([resealCase(locked, { passphrase: pass }), appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'race-b-')), 11), {})]);
    assert.ok(reseal.status === 'fulfilled' || append.status === 'fulfilled');
    const opened = await openCase(locked, join(root, 'open-race'), { passphrase: pass });
    assert.equal(opened.members, append.status === 'fulfilled' ? 4 : 3);
  });

  it('signs the public state: redirection, stripped signatures, key swaps, roll-back and forged lines are refused', async () => {
    const me = await pqPair();
    const pass = 'long enough passphrase for the case key';
    const locked = join(root, 'locked-signed');
    const made = await encryptCase(await plainCase(), locked, { recipients: [me.recipient], passphrase: pass });
    assert.match(made.fingerprint, /^ptp-fp1-([a-z2-7]{4}-){7}[a-z2-7]{4}$/u);
    const good = await checkSeal(locked, undefined, made.fingerprint);
    assert.equal(good.ok, true, good.problem);
    assert.equal(good.signature?.state, 'valid');
    assert.equal((await checkSeal(locked, undefined, 'ptp-fp1-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa')).signature?.problem, 'fingerprint-mismatch');
    const record = JSON.parse(await readFile(join(locked, 'signatures', `${good.signature?.seq}.json`), 'utf8')) as Record<string, unknown>;
    assert.deepEqual(checkSchema(record, JSON.parse(await readFile(new URL('../../../schema/case-statement-v1.schema.json', import.meta.url), 'utf8')) as Record<string, unknown>), []);
    const caseJson = await readFile(join(locked, 'case.json'), 'utf8');
    const sealText = await readFile(join(locked, 'seal.jsonl'), 'utf8');
    const signatures = await readFile(join(locked, 'signatures', `${good.signature?.seq}.json`), 'utf8');
    const signingAge = await readFile(join(locked, 'casekey', 'signing.age'));
    const signingEnvelope = await readFile(join(locked, 'keys', 'casekey__signing.age.json'));
    const restore = async (): Promise<void> => {
      await writeFile(join(locked, 'casekey', 'signing.age'), signingAge);
      await writeFile(join(locked, 'keys', 'casekey__signing.age.json'), signingEnvelope);
      await writeFile(join(locked, 'case.json'), caseJson);
      await writeFile(join(locked, 'seal.jsonl'), sealText);
      await rm(join(locked, 'signatures'), { recursive: true, force: true });
      await mkdir(join(locked, 'signatures'));
      await writeFile(join(locked, 'signatures', `${good.signature?.seq}.json`), signatures);
      await rm(join(locked, 'recipients', `${'e'.repeat(64)}.pub`), { force: true });
    };
    // Redirection: an extra recipient in case.json and recipients/.
    const evil = await pqPair();
    const evilId = 'e'.repeat(64);
    const plantRecipient = async (from: string): Promise<void> => {
      const info = JSON.parse(from) as { encrypted: { recipients: Array<{ kind: string; id: string }> } };
      info.encrypted.recipients.push({ kind: 'pq', id: evilId });
      await writeFile(join(locked, 'case.json'), JSON.stringify(info));
      await writeFile(join(locked, 'recipients', `${evilId}.pub`), JSON.stringify({ schema: 'print-to-pdf/case-recipient', schemaVersion: 1, kind: 'pq', pq: evil.recipient.kind === 'pq' ? evil.recipient.pq : '' }));
    };
    await plantRecipient(caseJson);
    assert.equal((await checkSeal(locked)).signature?.problem, 'case-json-changed');
    await assert.rejects(appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'redirect-')), 12), {}), (e: unknown) => e instanceof CryptError && e.reason === 'signature');
    // ... and with the signatures deleted: still refused, and a key holder will not sign it.
    await rm(join(locked, 'signatures'), { recursive: true });
    assert.equal((await checkSeal(locked)).signature?.problem, 'signatures-missing');
    // Nothing is ever "repaired": a key holder does not sign or reseal it.
    await assert.rejects(signCase(locked, { passphrase: pass }), (e: unknown) => e instanceof CryptError && e.reason === 'signature');
    await assert.rejects(resealCase(locked, { passphrase: pass }), (e: unknown) => e instanceof CryptError && e.reason === 'signature');
    // Downgrade: the signing key removed from case.json – upgrading is refused.
    const stripped = JSON.parse(caseJson) as { encrypted: Record<string, unknown> };
    delete stripped.encrypted['signing'];
    await plantRecipient(JSON.stringify(stripped));
    // The seal and the statements still show the case was signed: never
    // "not signed", also without a fingerprint.
    assert.equal((await checkSeal(locked)).signature?.problem, 'signing-removed');
    assert.equal((await checkSeal(locked, undefined, made.fingerprint)).signature?.problem, 'no-signing');
    // The case's own key still names the signing key: the downgrade is found
    // at once (before anything about adding a key is considered).
    await assert.rejects(signCase(locked, { passphrase: pass }), (e: unknown) => e instanceof CryptError && e.reason === 'state-changed');
    // Even when asked to add a key: the case's own key (wrapped with the
    // case key) names the signing key, so the downgrade is found.
    await makeOld(locked);
    await plantRecipient(await readFile(join(locked, 'case.json'), 'utf8'));
    await assert.rejects(signCase(locked, { passphrase: pass }, undefined, process.env, undefined, true), (e: unknown) => e instanceof CryptError && e.reason === 'state-changed');
    await assert.rejects(resealCase(locked, { passphrase: pass }), (e: unknown) => e instanceof CryptError && (e.reason === 'state-changed' || e.reason === 'signature'));
    await restore();
    // Key swap: another public key in case.json, signed by the attacker.
    const swap = newSigningKey();
    const swapped = JSON.parse(caseJson) as { encrypted: Record<string, unknown> };
    swapped.encrypted['signing'] = { alg: 'slh-dsa-sha2-128s', publicKey: swap.publicKey };
    await writeFile(join(locked, 'case.json'), JSON.stringify(swapped));
    const lines = sealText.split('\n').filter((l) => l !== '');
    const snap = { caseJson: new TextEncoder().encode(JSON.stringify(swapped)), recipients: new Map(await Promise.all((await readdir(join(locked, 'recipients'))).map(async (n) => [`recipients/${n}`, new Uint8Array(await readFile(join(locked, 'recipients', n)))] as const))), sealText, stamps: [] };
    await signState(locked, statementOf(made.caseId, snap, lines, 'x'), swap.secretKey);
    assert.equal((await checkSeal(locked, undefined, made.fingerprint)).signature?.problem, 'fingerprint-mismatch');
    await assert.rejects(signCase(locked, { passphrase: pass }), (e: unknown) => e instanceof CryptError && e.reason === 'signing-key-swapped');
    await restore();
    // A capture without a key, then confirmed by a key holder after opening it.
    const pin = pinAt(made.fingerprint, lines, true);
    const added = await appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'signed-extra-')), 13), { fingerprint: made.fingerprint, pin });
    assert.ok(added.pin !== undefined && added.pin.seq === pin.seq + 2 && added.pin.verified);
    assert.equal((await checkSeal(locked, undefined, made.fingerprint)).signature?.unsignedCaptures, 1);
    assert.equal((await signCase(locked, { passphrase: pass })).confirmed.length, 1);
    assert.equal((await checkSeal(locked, undefined, made.fingerprint)).signature?.unsignedCaptures, 0);
    const afterCapture = await readFile(join(locked, 'seal.jsonl'), 'utf8');
    // Roll-back to the state before the capture is refused for a device that saw it.
    await writeFile(join(locked, 'seal.jsonl'), sealText);
    await assert.rejects(appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'rolled-')), 14), { fingerprint: made.fingerprint, pin: added.pin as NonNullable<typeof added.pin> }), (e: unknown) => e instanceof CryptError && e.reason === 'signature');
    await writeFile(join(locked, 'seal.jsonl'), afterCapture);
    // Forged lines after the signature: a "resealed" line, and an "appended"
    // line that drops an item and changes the count.
    const current = afterCapture.split('\n').filter((l) => l !== '');
    const lastLine = JSON.parse(current[current.length - 1] as string) as { files: Record<string, string> } & Record<string, unknown>;
    const dropped = Object.fromEntries(Object.entries(lastLine.files).filter(([n]) => !n.startsWith('items/')));
    for (const patch of [{ reason: 'resealed' }, { reason: 'appended', members: 7, files: dropped }]) {
      await writeFile(join(locked, 'seal.jsonl'), `${[...current, forgeLine(current, patch)].join('\n')}\n`);
      assert.equal((await checkSeal(locked, undefined, made.fingerprint)).signature?.problem, 'unsigned-line', JSON.stringify(patch).slice(0, 40));
    }
    await writeFile(join(locked, 'seal.jsonl'), afterCapture);
    // A pair that adds no files is not what a capture writes.
    // (built as an attacker would: the root follows from the public leaves)
    const leaves = current.map((l) => JSON.parse(l) as { action?: string; change?: string; captureId?: string; manifestSha256?: string }).filter((l) => l.action === 'event' && l.change === 'added').map((l) => ({ captureId: l.captureId as string, manifestSha256: l.manifestSha256 as string, folder: 'x' }));
    const fake = { captureId: '00000000-0000-4000-8000-000000000000', manifestSha256: 'a'.repeat(64), folder: 'x' };
    const fakeRoot = await caseRoot([...leaves, fake]);
    const event = JSON.parse(current[current.length - 3] as string) as Record<string, unknown>;
    const emptyEvent = forgeLine(current, { ...event, action: 'event', change: 'added', captureId: fake.captureId, manifestSha256: fake.manifestSha256, members: leaves.length + 1, root: fakeRoot, files: undefined });
    await writeFile(join(locked, 'seal.jsonl'), `${[...current, emptyEvent, forgeLine([...current, emptyEvent], { ...lastLine, reason: 'appended', members: leaves.length + 1, root: fakeRoot })].join('\n')}\n`);
    assert.equal((await checkSeal(locked, undefined, made.fingerprint)).signature?.problem, 'unsigned-line');
    await writeFile(join(locked, 'seal.jsonl'), afterCapture);
    // Deleting the signature of the confirmation does not make the
    // confirmed state look unconfirmed: the confirmation line is unsigned then.
    const newest = Math.max(...(await readdir(join(locked, 'signatures'))).map((n) => Number.parseInt(n, 10)));
    const newestText = await readFile(join(locked, 'signatures', `${newest}.json`));
    await rm(join(locked, 'signatures', `${newest}.json`));
    assert.equal((await checkSeal(locked, undefined, made.fingerprint)).signature?.problem, 'unsigned-line');
    await writeFile(join(locked, 'signatures', `${newest}.json`), newestText);
    // System files in the time-stamp folder are ignored.
    await mkdir(join(locked, 'seal-stamps'), { recursive: true });
    await writeFile(join(locked, 'seal-stamps', '.DS_Store'), 'x');
    await writeFile(join(locked, 'seal-stamps', '._1.tsr'), 'x');
    assert.equal((await checkSeal(locked, undefined, made.fingerprint)).ok, true);
    // A signature left by a step cut short does not block later captures.
    await writeFile(join(locked, 'signatures', `${current.length + 2}.json`), '{}');
    await appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'after-orphan-')), 15), { fingerprint: made.fingerprint });
    assert.equal((await checkSeal(locked, undefined, made.fingerprint)).ok, true);
    // A stray file next to the recipients (as Finder writes on sticks) is ignored.
    await writeFile(join(locked, 'recipients', '._x.pub'), 'x');
    assert.equal((await checkSeal(locked, undefined, made.fingerprint)).ok, true);
    // A signature for a line that is not there yet (a step cut short) is ignored.
    await writeFile(join(locked, 'signatures', '999.json'), '{}');
    assert.equal((await checkSeal(locked, undefined, made.fingerprint)).ok, true);
    // Opening checks the fingerprint when one is given.
    await assert.rejects(openCase(locked, join(root, 'open-signed-wrong'), { passphrase: pass }, undefined, { fingerprint: 'ptp-fp1-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa' }), (e: unknown) => e instanceof CryptError && e.reason === 'signature');
    assert.equal((await openCase(locked, join(root, 'open-signed'), { passphrase: pass }, undefined, { fingerprint: made.fingerprint })).members, 4);
    // A destruction line written without a key is never taken as real.
    const now = (await readFile(join(locked, 'seal.jsonl'), 'utf8')).split('\n').filter((l) => l !== '');
    const lockedFiles = (JSON.parse(now[now.length - 1] as string) as { files: Record<string, string> }).files;
    const isKey = (n: string): boolean => n.startsWith('keys/') || n.startsWith('casekey/') || n.startsWith('shares/');
    const forgedDestroy = forgeLine(now, { action: 'destroyed', reason: undefined, files: Object.fromEntries(Object.entries(lockedFiles).filter(([n]) => !isKey(n))), destroyed: Object.keys(lockedFiles).filter(isKey).sort() });
    await writeFile(join(locked, 'seal.jsonl'), `${[...now, forgedDestroy].join('\n')}\n`);
    await assert.rejects(openCase(locked, join(root, 'open-forged-destroy'), { passphrase: pass }), (e: unknown) => e instanceof CryptError && e.reason === 'signature');
    await assert.rejects(destroyCase(locked, {}, { confirm: made.caseId }), (e: unknown) => e instanceof CryptError && e.reason === 'signature');
    assert.ok(await stat(join(locked, 'keys')).then(() => true, () => false));
  });

  it('gives cases made before signatures a key only with the case key, and checks fingerprints on the command line', async () => {
    const pass = 'long enough passphrase for the case key';
    const locked = join(root, 'locked-upgrade');
    const old = await encryptCase(await plainCase(), locked, { recipients: [], passphrase: pass });
    await makeOld(locked, pass);
    assert.equal((await checkSeal(locked)).signature?.state, 'none');
    // A statement left by a run cut short while adding a key, for a line
    // that exists by now, makes the check say the key was removed; a key
    // holder may still add one (the case's own key record decides).
    await mkdir(join(locked, 'signatures'), { recursive: true });
    await writeFile(join(locked, 'signatures', '2.json'), `${JSON.stringify({ signed: JSON.stringify({ schema: 'print-to-pdf/case-statement', schemaVersion: 1, caseId: old.caseId, seq: 2 }) })}\n`);
    assert.equal((await checkSeal(locked)).signature?.problem, 'signing-removed');
    await assert.rejects(signCase(locked, { passphrase: pass }), (e: unknown) => e instanceof CryptError && e.reason === 'not-anchored');
    const signed = await signCase(locked, { passphrase: pass }, undefined, process.env, undefined, true);
    assert.equal(signed.newKey, true);
    assert.equal((await checkSeal(locked, undefined, signed.fingerprint)).ok, true);
    // The new key is sealed to the case key only.
    const envelope = JSON.parse(await readFile(join(locked, 'keys', 'casekey__signing.age.json'), 'utf8')) as Envelope;
    assert.deepEqual(envelope.recipients, []);
    assert.equal((await openCase(locked, join(root, 'open-upgrade'), { passphrase: pass })).members, 2);
    // Without a case key an older case cannot get a key (use rekey instead).
    const me = await pqPair();
    const personal = join(root, 'locked-upgrade-personal');
    await encryptCase(await plainCase(), personal, { recipients: [me.recipient] });
    await makeOld(personal);
    await assert.rejects(signCase(personal, { identities: [me.identity] }, undefined, process.env, undefined, true), (e: unknown) => e instanceof CryptError && e.reason === 'no-key');
    // Destroying a signed case with a personal key only needs the fingerprint.
    const personalSigned = join(root, 'locked-destroy-personal');
    const ps = await encryptCase(await plainCase(), personalSigned, { recipients: [me.recipient] });
    await assert.rejects(destroyCase(personalSigned, { identities: [me.identity] }, { confirm: ps.caseId }), (e: unknown) => e instanceof CryptError && e.reason === 'not-anchored');
    const lines: string[] = [];
    const io = { out: (x: string) => lines.push(x), err: (x: string) => lines.push(x) };
    const env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'config') };
    assert.equal(await run(['case', 'check', locked, '--case-fingerprint', signed.fingerprint.toUpperCase().replaceAll('-', ' '), '--lang', 'en'], env, io), 0, lines.join('\n'));
    assert.ok(lines.some((l) => l.includes('matches the one given')));
    assert.equal(await run(['case', 'check', locked, '--case-fingerprint', 'ptp-fp1-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa', '--lang', 'en'], env, io), 1);
  });

  it('never rekeys or destroys a tampered case as if it were fine, and follows no links', async () => {
    const pass = 'long enough passphrase for the case key';
    const locked = join(root, 'locked-r3');
    const made = await encryptCase(await plainCase(), locked, { recipients: [], passphrase: pass });
    // Unconfirmed captures must be confirmed before a rekey.
    await appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'r3-')), 16), {});
    await assert.rejects(rekeyCase(locked, join(root, 'r3-new'), { passphrase: pass }, { recipients: [], passphrase: pass }), (e: unknown) => e instanceof CryptError && e.reason === 'signature');
    assert.equal((await signCase(locked, { passphrase: pass })).confirmed.length, 1);
    // A forged line: rekey and destroy refuse; destroy only on request, unsigned.
    const lines = (await readFile(join(locked, 'seal.jsonl'), 'utf8')).split('\n').filter((l) => l !== '');
    await writeFile(join(locked, 'seal.jsonl'), `${[...lines, forgeLine(lines, { reason: 'resealed' })].join('\n')}\n`);
    await assert.rejects(rekeyCase(locked, join(root, 'r3-new2'), { passphrase: pass }, { recipients: [], passphrase: pass }), (e: unknown) => e instanceof CryptError && e.reason === 'signature');
    await assert.rejects(destroyCase(locked, { passphrase: pass }, { confirm: made.caseId }), (e: unknown) => e instanceof CryptError && e.reason === 'signature');
    // A link in place of the lock file is never followed.
    const victim = join(root, 'r3-victim.txt');
    await writeFile(victim, 'keep me');
    const { symlink, utimes } = await import('node:fs/promises');
    await symlink(victim, join(locked, '.lock'));
    await utimes(victim, new Date(0), new Date(0));
    await assert.rejects(signCase(locked, { passphrase: pass }), (e: unknown) => e instanceof CryptError && e.reason === 'broken');
    assert.equal(await readFile(victim, 'utf8'), 'keep me');
    await rm(join(locked, '.lock'));
    const r = await destroyCase(locked, { passphrase: pass }, { confirm: made.caseId, forceUnsigned: true });
    assert.equal(r.unsigned, 'unsigned-line');
    await assert.rejects(openCase(locked, join(root, 'r3-open'), { passphrase: pass }));
  });

  it('lets holders destroy a case with their own key files (k of them)', async () => {
    const holders = await Promise.all([1, 2, 3].map(pqPair));
    const locked = join(root, 'locked-holders-destroy');
    const made = await encryptCase(await plainCase(), locked, { recipients: [], shares: { k: 2, holders: holders.map((h) => h.recipient), variant: 'B' } });
    await assert.rejects(destroyCase(locked, { identities: [(holders[0] as { identity: string }).identity] }, { confirm: made.caseId }), (e: unknown) => e instanceof CryptError && e.reason === 'needs-shares');
    const r = await destroyCase(locked, { identities: holders.slice(0, 2).map((h) => h.identity) }, { confirm: made.caseId });
    assert.equal(r.unsigned, undefined);
    assert.ok((await checkSeal(locked, undefined, made.fingerprint)).destroyed !== undefined);
  });

  it('finishes a reseal that was cut short, only when its signature covers it', async () => {
    const pass = 'long enough passphrase for the case key';
    const original = join(root, 'locked-journal');
    const made = await encryptCase(await plainCase(), original, { recipients: [], passphrase: pass });
    await appendToEncryptedCase(original, await capture(await mkdtemp(join(root, 'journal-')), 17), {});
    await signCase(original, { passphrase: pass });
    // The same case twice: one is resealed to the end, the other is put into
    // the state a run leaves when it stops after the journal.
    const done = join(root, 'locked-journal-done');
    const { cp } = await import('node:fs/promises');
    await cp(original, done, { recursive: true });
    const beforeSeal = await readFile(join(original, 'seal.jsonl'), 'utf8');
    await resealCase(done, { passphrase: pass });
    const afterSeal = await readFile(join(done, 'seal.jsonl'), 'utf8');
    const changed: Array<{ from: string; to: string; sha256: string }> = [];
    for (const n of await readdir(join(done, 'keys'))) {
      const newer = await readFile(join(done, 'keys', n));
      const older = await readFile(join(original, 'keys', n)).catch(() => undefined);
      if (older !== undefined && Buffer.compare(newer, older) !== 0) {
        const staged = `keys/${n}.${randomUUID()}.tmp`;
        await writeFile(join(original, staged), newer);
        changed.push({ from: staged, to: `keys/${n}`, sha256: createHash('sha256').update(newer).digest('hex') });
      }
    }
    assert.ok(changed.length > 0);
    const seq = afterSeal.split('\n').filter((l) => l !== '').length;
    const signature = await readFile(join(done, 'signatures', `${seq}.json`));
    const journal = (sealText: string): string => JSON.stringify({ schema: 'print-to-pdf/case-pending', schemaVersion: 1, baseSha256: createHash('sha256').update(beforeSeal).digest('hex'), sealText, moves: changed });
    // A forged journal (another new line, no signature for it) changes nothing.
    const lines = beforeSeal.split('\n').filter((l) => l !== '');
    await writeFile(join(original, 'seal.pending.json'), journal(`${[...lines, forgeLine(lines, { reason: 'resealed' })].join('\n')}\n`));
    assert.equal((await checkSeal(original)).pending, true);
    assert.equal(await finishInterrupted(original), 'dropped');
    assert.equal(await readFile(join(original, 'seal.jsonl'), 'utf8'), beforeSeal);
    assert.equal((await checkSeal(original, undefined, made.fingerprint)).ok, true);
    // Attacks through the journal change nothing: a link out of the case,
    // an unreadable journal, a target outside the allowed list.
    const outside = await mkdtemp(join(root, 'journal-outside-'));
    const { symlink } = await import('node:fs/promises');
    await symlink(outside, join(original, 'lnk'));
    await writeFile(join(original, 'evil.json.0b0f3a5e-1111-4222-8333-444455556666.tmp'), 'evil');
    const evilSha = createHash('sha256').update('evil').digest('hex');
    for (const body of [
      JSON.stringify({ schema: 'print-to-pdf/case-pending', schemaVersion: 1, baseSha256: 'x', sealText: afterSeal, moves: [{ from: 'evil.json.0b0f3a5e-1111-4222-8333-444455556666.tmp', to: 'lnk/pwned', sha256: evilSha }] }),
      'null',
      JSON.stringify({ schema: 'print-to-pdf/case-pending', schemaVersion: 1, baseSha256: 'x', sealText: '', moves: [null] }),
    ]) {
      await writeFile(join(original, 'seal.pending.json'), body);
      assert.equal(await finishInterrupted(original), 'dropped');
    }
    assert.deepEqual(await readdir(outside), []);
    assert.equal(await readFile(join(original, 'seal.jsonl'), 'utf8'), beforeSeal);
    await rm(join(original, 'lnk'));
    await rm(join(original, 'evil.json.0b0f3a5e-1111-4222-8333-444455556666.tmp'));
    // The real journal, with its signature and one file already moved.
    for (const c of changed) await writeFile(join(original, c.from), await readFile(join(done, c.to)));
    await writeFile(join(original, 'signatures', `${seq}.json`), signature);
    const first = changed[0] as { from: string; to: string };
    await rename(join(original, first.from), join(original, first.to));
    await writeFile(join(original, 'seal.pending.json'), journal(afterSeal));
    assert.equal((await checkSeal(original)).pending, true);
    assert.equal(await finishInterrupted(original), 'finished');
    assert.equal(await readFile(join(original, 'seal.jsonl'), 'utf8'), afterSeal);
    const check = await checkSeal(original, undefined, made.fingerprint);
    assert.equal(check.ok, true, check.problem);
    assert.equal((await openCase(original, join(root, 'open-journal'), { passphrase: pass })).members, 3);
  });

  it('keeps pins per case and folder, verified only when given, and never loses one', async () => {
    const env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'pins') };
    await writePin('a', ['/cases/x', '/real/x'], pinAt('ptp-fp1-a', ['l1', 'l2'], false), env);
    const got = await readPin('a', ['/cases/x'], env);
    assert.equal(got.pin?.seq, 2);
    assert.equal(got.otherCasesThere, false);
    assert.equal((await readPin('b', ['/real/x'], env)).otherCasesThere, true);
    assert.equal((await readPin('__proto__', ['/nowhere'], env)).pin, undefined);
    // An older run never moves a pin back or drops "verified".
    await writePin('a', ['/cases/x'], pinAt('ptp-fp1-a', ['l1'], true), env);
    assert.deepEqual([(await readPin('a', [], env)).pin?.seq, (await readPin('a', [], env)).pin?.verified], [2, true]);
    // Another fingerprint replaces a pin only when asked.
    await writePin('a', [], pinAt('ptp-fp1-z', ['l1'], true), env);
    assert.equal((await readPin('a', [], env)).pin?.fingerprint, 'ptp-fp1-a');
    await writePin('a', [], pinAt('ptp-fp1-z', ['l1'], true), env, true);
    assert.equal((await readPin('a', [], env)).pin?.fingerprint, 'ptp-fp1-z');
    await Promise.all(Array.from({ length: 40 }, (_, i) => writePin(`c${i}`, [`/cases/${i}`], pinAt('ptp-fp1-c', ['l'], true), env)));
    for (let i = 0; i < 40; i += 1) assert.ok((await readPin(`c${i}`, [`/cases/${i}`], env)).pin !== undefined, `pin ${i}`);
    await writeFile(join(root, 'pins', 'case-pins.json'), '{broken');
    await assert.rejects(readPin('a', ['/cases/x'], env));
  });

  it('refuses high-risk captures outside an encrypted case and opens new cases encrypted', async () => {
    const lines: string[] = [];
    const io = { out: (t: string) => lines.push(t), err: (t: string) => lines.push(t) };
    const list = join(root, 'links.txt');
    await writeFile(list, 'https://example.org/\n');
    // Pins go to a configuration folder of this test, never to the user's own.
    const cfg = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'init-cfg') };
    assert.equal(await run(['--profile', 'high-risk', '--out', join(root, 'hr-out'), '--no-time-sync', '--no-adblock', '--lang', 'en', list], cfg, io), 2);
    assert.match(lines.join('\n'), /only straight into an encrypted case file/u);
    const pub = join(root, 'init.pub');
    await writeFile(pub, `${await identityToRecipient(await generateHybridIdentity())}\n`);
    const target = join(root, 'new-locked');
    lines.length = 0;
    assert.equal(await run(['case', 'init', target, '--title', TITLE, '--recipient', pub, '--no-timestamp', '--lang', 'en'], cfg, io), 0, lines.join('\n'));
    assert.ok(await readFile(join(root, 'init-cfg', 'case-pins.json'), 'utf8').then(() => true, () => false), 'the pin is in the test configuration');
    assert.ok(!(await allBytes(target)).includes(TITLE), 'the title is locked');
    assert.equal((await checkSeal(target)).ok, true);
  });
});

describe('Classic McEliece and pq+mce (needs libmceliece)', { skip: MCE === undefined ? 'PRINT_TO_PDF_MCELIECE_DIR not set' : false }, () => {
  it('opens "pq+mce" only with both keys, and "mce" alone without any lattice method', async () => {
    const plain = await plainCase();
    const both = join(root, 'both.key');
    const made = await makeKeyFiles(both, 'pq+mce');
    const keys = parseSecret(await readFile(both, 'utf8'));
    if (process.platform !== 'win32') assert.equal((await stat(both)).mode & 0o777, 0o600);
    const locked = join(root, 'locked-mce');
    await encryptCase(plain, locked, { recipients: [parseRecipient(await readFile(made.publicFile, 'utf8'))] });
    await assert.rejects(openCase(locked, join(root, 'mce-pq-only'), { identities: keys.pqIdentities ?? [] }), (e: unknown) => e instanceof CryptError && e.reason === 'wrong-key');
    await assert.rejects(openCase(locked, join(root, 'mce-mce-only'), { mceSecretKeys: keys.mceSecretKeys ?? [] }), (e: unknown) => e instanceof CryptError && e.reason === 'wrong-key');
    assert.equal((await openCase(locked, join(root, 'mce-both'), { identities: keys.pqIdentities ?? [], mceSecretKeys: keys.mceSecretKeys ?? [] })).members, 2);
    // Captures can be added with the public keys only.
    assert.equal((await appendToEncryptedCase(locked, await capture(await mkdtemp(join(root, 'mce-extra-')), 4), {})).event.members, 3);
    const mceOnly = join(root, 'mce-only.key');
    const m2 = await makeKeyFiles(mceOnly, 'mce');
    const locked2 = join(root, 'locked-mce-only');
    await encryptCase(await plainCase(), locked2, { recipients: [parseRecipient(await readFile(m2.publicFile, 'utf8'))] });
    assert.equal((await openCase(locked2, join(root, 'open-mce-only'), { mceSecretKeys: parseSecret(await readFile(mceOnly, 'utf8')).mceSecretKeys ?? [] })).members, 2);
  });
});
