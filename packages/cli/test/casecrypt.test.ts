/**
 * What: Tests for encrypted case files: encrypting a plain case, checking
 *   the seal without any key, opening with a key, a passphrase, or k of n
 *   shares (variants A and B), and refusing old keys, weak passphrases,
 *   wrong keys, false shares and any change to the locked files.
 * Why: An encrypted case must reveal nothing readable, stay provably
 *   complete without a key, and open only with what the person chose.
 * Security/quality: Looks for titles, addresses and folder names in every
 *   byte of the encrypted case; uses capture folders made by the real
 *   writer; decrypts share files the way a holder would (with the age
 *   library and their own key).
 */
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { Decrypter, generateHybridIdentity, generateIdentity, identityToRecipient } from 'age-encryption';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { addToCase, initCase } from '../src/case.ts';
import { checkSeal, CryptError, encryptCase, isEncryptedCase, openCase, writeNewCaseKey } from '../src/casecrypt.ts';
import { saveBundle } from '../src/writer.ts';

let root = '';
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

const TITLE = 'Hafen Nord Geheimrecherche';

/** A plain case with two captures (test helper). */
async function plainCase(): Promise<string> {
  if (root === '') root = await mkdtemp(join(tmpdir(), 'ptp-crypt-'));
  const base = await mkdtemp(join(root, 'plain-'));
  const loose = join(base, 'loose');
  await mkdir(loose, { recursive: true });
  const dir = join(base, 'case');
  await initCase(dir, { title: TITLE });
  for (const n of [1, 2]) {
    const date = new Date(Date.UTC(2026, 11, 13, 9, 0, n));
    const url = `https://secret-source.example/${n}`;
    const c: Capture = {
      pdf: Uint8Array.of(1, 2, n), sha256: '', suggestedName: `p${n}.pdf`, baseName: `Quelle${n}`, url, finalUrl: url,
      title: `Quelle ${n}`, retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, n), notes: [],
      docInfo: buildPdfDocumentInfo({ url, title: `Quelle ${n}`, retrievedAt: date, offsetMinutes: 60 }),
    };
    const saved = await saveBundle(loose, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } });
    await addToCase(dir, saved.folder, { note: 'from the harbour team' });
  }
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

describe('encrypted case files', () => {
  it('locks everything readable, checks without a key and opens with the key', async () => {
    const plain = await plainCase();
    const keyFile = join(root, 'me.key');
    const { recipient } = await writeNewCaseKey(keyFile);
    assert.equal((await stat(keyFile)).mode & 0o777, process.platform === 'win32' ? (await stat(keyFile)).mode & 0o777 : 0o600);
    const locked = join(root, 'locked');
    const made = await encryptCase(plain, locked, { recipients: [recipient] });
    assert.equal(made.members, 2);
    assert.equal(await isEncryptedCase(locked), true);
    const bytes = await allBytes(locked);
    for (const secret of [TITLE, 'secret-source.example', 'Quelle', 'harbour team', '__ptp']) assert.ok(!bytes.includes(secret), `leaks ${secret}`);
    const seal = await checkSeal(locked);
    assert.equal(seal.ok, true, seal.problem);
    assert.equal(seal.members, 2);
    assert.equal(seal.root, made.root);
    const opened = join(root, 'opened');
    const back = await openCase(locked, opened, { identities: [(await readFile(keyFile, 'utf8')).trim()] });
    assert.deepEqual(back, { members: 2, root: made.root });
    assert.match(await readFile(join(opened, 'case.json'), 'utf8'), new RegExp(TITLE, 'u'));
    await assert.rejects(openCase(locked, join(root, 'wrong'), { identities: [await generateHybridIdentity()] }), (e: unknown) => e instanceof CryptError && e.reason === 'wrong-key');
    await assert.rejects(encryptCase(plain, locked, { recipients: [recipient] }), (e: unknown) => e instanceof CryptError && e.reason === 'exists');
  });

  it('refuses old keys and weak passphrases, and opens with a long passphrase', async () => {
    const plain = await plainCase();
    const legacy = await identityToRecipient(await generateIdentity());
    await assert.rejects(encryptCase(plain, join(root, 'x1'), { recipients: [legacy] }), (e: unknown) => e instanceof CryptError && e.reason === 'bad-recipient');
    await assert.rejects(encryptCase(plain, join(root, 'x2'), { recipients: [], passphrase: 'short' }), (e: unknown) => e instanceof CryptError && e.reason === 'weak-passphrase');
    const pass = 'burst swarm slender curve ability various';
    const locked = join(root, 'locked-pass');
    await encryptCase(plain, locked, { recipients: [], passphrase: pass });
    assert.equal((await openCase(locked, join(root, 'opened-pass'), { passphrase: pass })).members, 2);
    await assert.rejects(openCase(locked, join(root, 'opened-pass-2'), { passphrase: `${pass} wrong` }), (e: unknown) => e instanceof CryptError && e.reason === 'wrong-key');
  });

  it('opens with k of n shares (variant A next to a personal key, variant B alone) and refuses false shares', async () => {
    const holders = await Promise.all([1, 2, 3].map(async () => generateHybridIdentity()));
    const holderRecipients = await Promise.all(holders.map(identityToRecipient));
    /** What a holder does: decrypt their own share file. */
    const shareOf = async (locked: string, holder: number): Promise<string> => {
      const names = (await readdir(join(locked, 'shares'))).sort((a, b) => Number(a.split('-')[1]?.split('.')[0]) - Number(b.split('-')[1]?.split('.')[0]));
      const d = new Decrypter();
      d.addIdentity(holders[holder] as string);
      return new TextDecoder().decode(await d.decrypt(new Uint8Array(await readFile(join(locked, 'shares', names[holder] as string)))));
    };
    const personal = await generateHybridIdentity();
    const plainA = await plainCase();
    const a = join(root, 'locked-a');
    await encryptCase(plainA, a, { recipients: [await identityToRecipient(personal)], shares: { k: 2, holders: holderRecipients, variant: 'A' } });
    assert.equal((await openCase(a, join(root, 'open-a1'), { identities: [personal] })).members, 2);
    assert.equal((await openCase(a, join(root, 'open-a2'), { shares: [await shareOf(a, 0), await shareOf(a, 2)] })).members, 2);
    await assert.rejects(openCase(a, join(root, 'open-a3'), { shares: [await shareOf(a, 1)] }), (e: unknown) => e instanceof CryptError && e.reason === 'bad-share');
    const plainB = await plainCase();
    await assert.rejects(encryptCase(plainB, join(root, 'b-bad'), { recipients: [await identityToRecipient(personal)], shares: { k: 2, holders: holderRecipients, variant: 'B' } }), (e: unknown) => e instanceof CryptError && e.reason === 'no-key');
    const b = join(root, 'locked-b');
    await encryptCase(plainB, b, { recipients: [], shares: { k: 2, holders: holderRecipients, variant: 'B' } });
    assert.equal((await openCase(b, join(root, 'open-b'), { shares: [await shareOf(b, 1), await shareOf(b, 2)] })).members, 2);
    // A share of another case does not open this one.
    await assert.rejects(openCase(b, join(root, 'open-b2'), { shares: [await shareOf(a, 0), await shareOf(b, 2)] }), (e: unknown) => e instanceof CryptError && e.reason === 'bad-share');
  });

  it('finds any change to the locked files or the seal', async () => {
    const plain = await plainCase();
    const id = await generateHybridIdentity();
    const locked = join(root, 'locked-t');
    await encryptCase(plain, locked, { recipients: [await identityToRecipient(id)] });
    const item = join(locked, 'items', (await readdir(join(locked, 'items')))[0] as string);
    const good = await readFile(item);
    const bad = Buffer.from(good);
    bad[bad.length - 5] = (bad[bad.length - 5] ?? 0) ^ 1;
    await writeFile(item, bad);
    assert.match((await checkSeal(locked)).problem ?? '', /missing or changed/u);
    await assert.rejects(openCase(locked, join(root, 'open-t'), { identities: [id] }), (e: unknown) => e instanceof CryptError && e.reason === 'broken');
    await writeFile(item, good);
    const seal = join(locked, 'seal.jsonl');
    const text = await readFile(seal, 'utf8');
    await writeFile(seal, text.replace('"members":2', '"members":3'));
    assert.equal((await checkSeal(locked)).ok, false);
    await writeFile(seal, text);
    assert.equal((await checkSeal(locked)).ok, true);
  });
});
