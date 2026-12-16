/**
 * What: Tests for the OCFL rules without file access: object paths after
 *   layout 0003, inventories of new versions, the form check of
 *   inventories and the head state.
 * Why: The storage root must be valid OCFL 1.1 so other tools can check a
 *   case without this one; a hand-made inventory must never lead a reader
 *   outside the object.
 * Security/quality: The layout example of the extension's specification is
 *   reproduced; bad paths and bad inventories are refused.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { encodeObjectId, headFiles, inventoryProblems, isLogicalPath, nextInventory, ocflDigest, ocflObjectPath, versionTime } from '../src/ocfl.ts';

const t = (s: string) => new TextEncoder().encode(s);

describe('OCFL layout 0003', () => {
  it('builds the path from the hash tuples and the encoded identifier', async () => {
    // Example from the extension's specification.
    assert.equal(await ocflObjectPath('object-01'), '3c0/ff4/240/object-01');
    assert.equal(await ocflObjectPath('urn:uuid:91f3aaaa-1b3d-4e5f-8a9b-0c1d2e3f4a5b'), '210/780/283/urn%3auuid%3a91f3aaaa-1b3d-4e5f-8a9b-0c1d2e3f4a5b');
    assert.equal(encodeObjectId('a.b/c ü', 'x'), 'a%2eb%2fc%20%c3%bc');
    const long = 'x'.repeat(120);
    assert.equal(encodeObjectId(long, 'd'.repeat(64)), `${'x'.repeat(100)}-${'d'.repeat(64)}`);
  });

  it('allows only plain relative logical paths', () => {
    for (const ok of ['a', 'a/b.json', 'custody/1.json']) assert.equal(isLogicalPath(ok), true, ok);
    for (const bad of ['', '/a', 'a/', 'a//b', '../a', 'a/./b', 'a\\b', 'a\u0000b']) assert.equal(isLogicalPath(bad), false, JSON.stringify(bad));
  });
});

describe('OCFL inventories', () => {
  it('adds versions as forward deltas and keeps every earlier file', async () => {
    const now = new Date('2026-12-15T09:12:34.567Z');
    const v1 = await nextInventory(undefined, 'urn:x', new Map([['a/1.json', t('1')], ['b.txt', t('same')]]), now);
    assert.equal(v1.inventory.head, 'v1');
    assert.deepEqual(v1.toWrite.map((f) => f.contentPath).sort(), ['v1/content/a/1.json', 'v1/content/b.txt']);
    assert.equal(v1.inventory.versions.v1?.created, '2026-12-15T09:12:00Z');
    const v2 = await nextInventory(v1.inventory, 'urn:x', new Map([['a/2.json', t('2')], ['c.txt', t('same')]]), now);
    assert.equal(v2.inventory.head, 'v2');
    // Content already stored is not stored again.
    assert.deepEqual(v2.toWrite.map((f) => f.contentPath), ['v2/content/a/2.json']);
    const head = headFiles(v2.inventory);
    assert.deepEqual([...head.keys()].sort(), ['a/1.json', 'a/2.json', 'b.txt', 'c.txt']);
    assert.equal(head.get('c.txt')?.contentPath, 'v1/content/b.txt');
    assert.deepEqual(inventoryProblems(v2.inventory, 'urn:x'), []);
  });

  it('skips the very same file under a stored path and refuses other bytes there', async () => {
    const now = new Date('2026-12-16T09:00:00Z');
    const v1 = await nextInventory(undefined, 'urn:x', new Map([['device-signatures/device-a.json', t('record')], ['log/1.jsonl', t('1')]]), now);
    // A device's record next to its second line: the same bytes, so nothing changes.
    const v2 = await nextInventory(v1.inventory, 'urn:x', new Map([['device-signatures/device-a.json', t('record')], ['log/2.jsonl', t('2')]]), now);
    assert.deepEqual(v2.toWrite.map((f) => f.contentPath), ['v2/content/log/2.jsonl']);
    assert.deepEqual([...headFiles(v2.inventory).keys()].sort(), ['device-signatures/device-a.json', 'log/1.jsonl', 'log/2.jsonl']);
    await assert.rejects(nextInventory(v2.inventory, 'urn:x', new Map([['log/1.jsonl', t('changed')]]), now), /exists already with other content/u);
  });

  it('refuses bad paths and a path that is also a folder', async () => {
    await assert.rejects(nextInventory(undefined, 'urn:x', new Map([['../x', t('1')]]), new Date()), /Bad logical path/u);
    await assert.rejects(nextInventory(undefined, 'urn:x', new Map([['a', t('1')], ['a/b', t('2')]]), new Date()), /also a folder/u);
  });

  it('finds hand-made inventories that would lead elsewhere', async () => {
    const { inventory } = await nextInventory(undefined, 'urn:x', new Map([['a', t('1')]]), new Date());
    const d = await ocflDigest(t('1'));
    assert.deepEqual(inventoryProblems({ ...inventory, manifest: { [d]: ['../outside'] } }), [`bad content path ../outside`]);
    assert.match(inventoryProblems({ ...inventory, manifest: { [d]: ['v2/content/a'] } }).join(), /bad content path/u);
    assert.match(inventoryProblems({ ...inventory, head: 'v3' }).join(), /versions are not v1 to head/u);
    assert.match(inventoryProblems({ ...inventory, digestAlgorithm: 'md5' }).join(), /not sha256/u);
    assert.match(inventoryProblems(inventory, 'urn:y').join(), /id does not match/u);
    assert.match(inventoryProblems({ ...inventory, extra: 1 }).join(), /unknown field extra/u);
  });

  it('rounds version times down to the minute in UTC', () => {
    assert.equal(versionTime(new Date('2026-12-15T23:59:59.999+01:00')), '2026-12-15T22:59:00Z');
  });
});
