/**
 * What: Tests which signed statement counts for a line of the case log:
 *   only one made for exactly this case, number and line.
 * Why: A statement is validly signed for good; put next to another line it
 *   must be a finding, not a confirmation.
 * Security/quality: Temporary folders only; no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { checkAnyCase } from '../src/caseops.ts';
import { initOcflCase, ocflRemoveOrNote, readOcflCase } from '../src/ocflcase.ts';
import { statementBytes, statementFits } from '../src/plainsign.ts';
import { keyWithoutStatement } from './support/plainkey.ts';

let root = '';
before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-statement-'));
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

describe('a signed statement', () => {
  it('counts only for its own case, number and line', async () => {
    const d = join(root, 'case');
    await initOcflCase(d, { env: { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg') } });
    const work = await mkdtemp(join(root, 'work-'));
    await cp(join(d, 'case.json'), join(work, 'case.json'));
    const first = await readOcflCase(d);
    const caseId = first.store.info.caseId;
    const key = await keyWithoutStatement(work, caseId, 'signatur-passwort-456');
    const caseJson = new Uint8Array(await readFile(join(work, 'case.json')));
    await writeFile(join(d, 'case.json'), caseJson);
    const sign = (lines: readonly string[]): Uint8Array => statementBytes(caseId, lines, caseJson, key.secretKey, new Date().toISOString(), 'state');
    await first.store.commitLog(new Map([['signatures/1.json', sign(first.lines)]]), new Date());
    await ocflRemoveOrNote(d, 'note', { note: 'the line that is there' });
    assert.equal((await checkAnyCase(d)).ok, true);
    const lines = (await readOcflCase(d)).lines;
    // Genuinely signed, for a line 2 that is not the one in this case.
    const other = `${lines[1] as string} `;
    const foreign = sign([lines[0] as string, other]);
    const { publicKey } = key.signing;
    assert.equal(await statementFits(foreign, caseId, 2, other, publicKey), true);
    assert.equal(await statementFits(foreign, caseId, 2, lines[1] as string, publicKey), false, 'another line');
    assert.equal(await statementFits(foreign, caseId, 3, other, publicKey), false, 'another number');
    assert.equal(await statementFits(foreign, randomUUID(), 2, other, publicKey), false, 'another case');
    assert.equal(await statementFits(undefined, caseId, 2, other, publicKey), false);
    await (await readOcflCase(d)).store.commitLog(new Map([['signatures/2.json', foreign]]), new Date());
    const check = await checkAnyCase(d);
    assert.equal(check.ok, false);
    assert.deepEqual(check.storage?.orphans, ['case log: signatures/2.json']);
  });
});
