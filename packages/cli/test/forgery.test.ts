/**
 * What: Tests three checks against forged cases, each on its own: the history
 *   every stored version tells against the one at the top, the links between
 *   the lines of a seal, and the recipients a signature covers.
 * Why: A careless change is caught by a hash long before these checks. Only
 *   someone who works out every hash again gets as far as them, so without
 *   such a forgery nobody would notice if one of them were gone.
 * Security/quality: Everything else about each forged case fits, which a
 *   test shows by letting the same steps without the forgery pass. Copies in
 *   folders for temporary files only; no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { inventoryText, type OcflInventory, ocflObjectPath, sidecarText } from '@print-to-pdf/core';
import { useTestLibraries } from './support/testlibs.ts';

useTestLibraries('signing');
// Loaded after the fast signing is in place (see testlibs.ts).
const { initCase } = await import('../src/case.ts');
const { checkSeal, encryptCase } = await import('../src/casecrypt.ts');
const { linesOf, sealLine, sha } = await import('../src/caseformat.ts');
const { makeKey, publicFileOf } = await import('../src/casekeys.ts');
const { newSigningKey, signStatement, statementOf, storeStatement, takeSnapshot } = await import('../src/casesign.ts');
const { checkOcflCase, initOcflCase, ocflRemoveOrNote, readOcflCase } = await import('../src/ocflcase.ts');
const { unpackSample } = await import('./support/casesample.ts');

const PASS = 'burst swarm slender curve ability various';

let root = '';
before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-forgery-'));
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

/** A path that does not exist yet, below the folder of this run (test helper). */
const fresh = async (): Promise<string> => join(await mkdtemp(join(root, 'w-')), 'new');

/** The fields of a seal line without its own hash (test helper). */
type SealBody = Parameters<typeof sealLine>[0];

/**
 * What: Writes a seal again after a change to its lines: every line gets a
 *   new link and a new hash. "link" may give a line another link.
 * Why: Anyone who can write to a case can do this without a key.
 * Security/quality: The hash of a line is made after its link, so a wrong
 *   link is the only thing wrong with it, and later lines link to it.
 */
async function rewriteSeal(dir: string, change: (body: SealBody) => SealBody, link: (prev: string | null, seq: number) => string | null = (prev) => prev): Promise<string[]> {
  const out: string[] = [];
  for (const line of linesOf(await readFile(join(dir, 'seal.jsonl'), 'utf8'))) {
    const { sha256: _old, ...body } = JSON.parse(line) as SealBody & { sha256: string };
    const last = out.at(-1);
    out.push(sealLine({ ...change(body), prev: link(last === undefined ? null : sha(last), out.length + 1) }));
  }
  await writeFile(join(dir, 'seal.jsonl'), `${out.join('\n')}\n`);
  return out;
}

describe('a forged history of a stored object', () => {
  it('is found in every version, although each inventory fits its own hash', async () => {
    const dir = await fresh();
    await initOcflCase(dir, {});
    for (const note of ['second', 'third']) await ocflRemoveOrNote(dir, 'note', { note });
    const { logObject } = (await readOcflCase(dir)).store.info;
    const id = `urn:uuid:${logObject}`;
    const object = join(dir, 'ocfl', ...(await ocflObjectPath(id)).split('/'));
    /** Writes the inventory of a version and its hash. */
    const put = async (version: string, text: string): Promise<void> => {
      await writeFile(join(object, version, 'inventory.json'), text);
      await writeFile(join(object, version, 'inventory.json.sha256'), sidecarText(sha(text)));
    };
    // The version whose inventory is forged, and the one it tells wrongly.
    for (const [version, about] of [['v1', 'v1'], ['v2', 'v1'], ['v2', 'v2']] as const) {
      const text = await readFile(join(object, version, 'inventory.json'), 'utf8');
      const inventory = JSON.parse(text) as OcflInventory;
      assert.equal(inventoryText(inventory), text);
      await put(version, text);
      assert.deepEqual([(await checkOcflCase(dir)).ok], [true], 'written again without a change');
      const told = inventory.versions[about];
      assert.ok(told !== undefined);
      await put(version, inventoryText({ ...inventory, versions: { ...inventory.versions, [about]: { ...told, created: '2020-01-01T00:00:00Z' } } }));
      const check = await checkOcflCase(dir);
      assert.deepEqual([check.ok, check.storage?.problems], [false, [`${object}/${version}: history of ${about} differs from the root inventory`]]);
      await put(version, text);
    }
  });
});

describe('a forged link in a seal', () => {
  it('is found at every line, although the hash of each line fits', async () => {
    // Without a signature nothing but the link can tell.
    const { dir } = await unpackSample('format1', await fresh());
    const lines = await rewriteSeal(dir, (b) => b);
    assert.ok(lines.length > 2);
    assert.equal((await checkSeal(dir)).ok, true, 'written again without a change');
    for (const seq of lines.keys()) {
      for (const wrong of [sha('another line'), ...(seq === 0 ? [] : [null])]) {
        await rewriteSeal(dir, (b) => b, (prev, at) => (at === seq + 1 ? wrong : prev));
        const check = await checkSeal(dir);
        assert.deepEqual([check.ok, check.problem], [false, `line ${seq + 1}: link broken`]);
      }
    }
  });
});

describe('recipients exchanged after the last signature', () => {
  it('are found, although the seal lists the new file', async () => {
    const [plain, dir] = [await fresh(), await fresh()];
    await initCase(plain, {});
    const mine = (await makeKey('pq')).recipient;
    await encryptCase(plain, dir, { recipients: [mine], passphrase: PASS });
    // A signing key this test knows takes the place of the case's own one.
    const key = newSigningKey();
    const info = JSON.parse(await readFile(join(dir, 'case.json'), 'utf8')) as { caseId: string; encrypted: { recipients: { id: string }[]; signing: { publicKey: string } } };
    info.encrypted.signing.publicKey = key.publicKey;
    await writeFile(join(dir, 'case.json'), `${JSON.stringify(info, null, 2)}\n`);
    /** Signs the seal as it is now, over the recipients of a given moment. */
    const sign = async (recipients: Awaited<ReturnType<typeof takeSnapshot>>['recipients']): Promise<void> => {
      const now = await takeSnapshot(dir);
      await storeStatement(dir, signStatement(statementOf(info.caseId, { ...now, recipients }, linesOf(now.sealText), '2026-12-16T10:00:00+01:00'), key.secretKey));
    };
    const signed = (await takeSnapshot(dir)).recipients;
    await sign(signed);
    const good = await checkSeal(dir);
    assert.deepEqual([good.ok, good.signature?.state], [true, 'valid'], 'signed again without a change');

    // Someone else's key under the name of the first recipient.
    const file = `recipients/${info.encrypted.recipients[0]?.id}.pub`;
    assert.ok(signed.has(file));
    const other = `${JSON.stringify(publicFileOf((await makeKey('pq')).recipient))}\n`;
    await writeFile(join(dir, file), other);
    await rewriteSeal(dir, (b) => (b.files === undefined ? b : { ...b, files: { ...b.files, [file]: sha(other) } }));
    await sign(signed);
    const check = await checkSeal(dir);
    assert.deepEqual([check.ok, check.structuralOk, check.signature?.problem], [false, true, 'recipients-changed']);
    // The same state with the new file under the signature passes, so the
    // recipients are the only thing that did not fit.
    await sign((await takeSnapshot(dir)).recipients);
    assert.equal((await checkSeal(dir)).ok, true);
  });
});
