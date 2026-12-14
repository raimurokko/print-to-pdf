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
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { generateHybridIdentity, generateIdentity, identityToRecipient } from 'age-encryption';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { addToCase, initCase } from '../src/case.ts';
import { appendToEncryptedCase, checkSeal, CryptError, encryptCase, isEncryptedCase, openCase, rekeyCase, resealCase, destroyCase } from '../src/casecrypt.ts';
import { fileKeyOf, KeyError, makeKeyFiles, openWithKey, parseRecipient, parseSecret, type Envelope, type PublicRecipient } from '../src/casekeys.ts';
import { run } from '../src/run.ts';
import { saveBundle } from '../src/writer.ts';
import { checkSchema } from '../../core/test/schema-check.ts';

let root = '';
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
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

  it('rekeys a case to new recipients, keeping its log and root', async () => {
    const plain = await plainCase();
    const oldKey = await pqPair();
    const newKey = await pqPair();
    const locked = join(root, 'locked-old');
    const made = await encryptCase(plain, locked, { recipients: [oldKey.recipient] });
    const moved = await rekeyCase(locked, join(root, 'locked-new'), { identities: [oldKey.identity] }, { recipients: [newKey.recipient] });
    assert.equal(moved.root, made.root);
    assert.equal(moved.caseId, made.caseId);
    assert.equal((await openCase(join(root, 'locked-new'), join(root, 'open-new'), { identities: [newKey.identity] })).members, 2);
    await assert.rejects(openCase(join(root, 'locked-new'), join(root, 'open-new-old'), { identities: [oldKey.identity] }), (e: unknown) => e instanceof CryptError && e.reason === 'wrong-key');
    assert.equal((await checkSeal(locked)).ok, true, 'the old case is left as it is');
    assert.deepEqual(await readdir(tmpdir()).then((n) => n.filter((x) => x.startsWith('ptp-rekey-'))), [], 'no plain staging folder is left');
  });

  it('destroys a case by destroying its keys: nobody can open it, the seal records it', async () => {
    const plain = await plainCase();
    const me = await pqPair();
    const pass = 'long enough passphrase for the case key';
    const locked = join(root, 'locked-destroy');
    const made = await encryptCase(plain, locked, { recipients: [me.recipient], passphrase: pass });
    await assert.rejects(destroyCase(locked, { identities: [me.identity] }, { confirm: 'wrong' }), (e: unknown) => e instanceof CryptError && e.reason === 'not-confirmed');
    await assert.rejects(destroyCase(locked, { identities: [(await pqPair()).identity] }, { confirm: made.caseId }), (e: unknown) => e instanceof CryptError && e.reason === 'wrong-key');
    const r = await destroyCase(locked, { identities: [me.identity] }, { confirm: made.caseId, note: 'retention period over' });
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

  it('refuses high-risk captures outside an encrypted case and opens new cases encrypted', async () => {
    const lines: string[] = [];
    const io = { out: (t: string) => lines.push(t), err: (t: string) => lines.push(t) };
    const list = join(root, 'links.txt');
    await writeFile(list, 'https://example.org/\n');
    assert.equal(await run(['--profile', 'high-risk', '--out', join(root, 'hr-out'), '--no-time-sync', '--no-adblock', '--lang', 'en', list], {}, io), 2);
    assert.match(lines.join('\n'), /only straight into an encrypted case file/u);
    const pub = join(root, 'init.pub');
    await writeFile(pub, `${await identityToRecipient(await generateHybridIdentity())}\n`);
    const target = join(root, 'new-locked');
    lines.length = 0;
    assert.equal(await run(['case', 'init', target, '--title', TITLE, '--recipient', pub, '--no-timestamp', '--lang', 'en'], {}, io), 0, lines.join('\n'));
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
