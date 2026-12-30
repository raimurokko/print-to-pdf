/**
 * What: Tests the search for key shares in plain form: what counts as one,
 *   how shares are counted, what is skipped or named as not searched; that
 *   captures with a share are not taken into a case; and that a case that
 *   holds one already still passes its check, with the capture named.
 * Why: Enough shares open the encrypted case. One that lies in a case goes
 *   along whenever the case is passed on, and a case stored in OCFL never
 *   loses a file again.
 * Security/quality: Every result and every message is searched for the
 *   values of the shares (see support/keyshares.ts). Refusals are compared
 *   with a listing of the whole folder. What a system cannot do is skipped
 *   with the reason.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { chmod, mkdir, mkdtemp, open, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { constants } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { after, before, describe, it, type TestContext } from 'node:test';
import { assertNoShareValue, cli, foundNone, NOTHING, ordered, rememberShare, saveCapture, search, searchIn, share, shareValue, type ShareSearch, someHash, textOf, treeOf } from './support/keyshares.ts';
import { useTestLibraries } from './support/testlibs.ts';

useTestLibraries('signing', 'passphrases');
// Loaded after the fast libraries are in place (see testlibs.ts).
const { Decrypter, generateHybridIdentity, identityToRecipient } = await import('age-encryption');
const { addToCase, initCase } = await import('../src/case.ts');
const { checkAnyCase } = await import('../src/caseops.ts');
const { checkSeal } = await import('../src/casecrypt.ts');
const { importCapture, importLegacyCase, initOcflCase, readOcflCase } = await import('../src/ocflcase.ts');
const { unpackSample } = await import('./support/casesample.ts');

const WINDOWS = process.platform === 'win32';
const PASS = 'burst swarm slender curve ability various';
/** The largest file the search looks into. */
const LIMIT = 64 * 1024;

let root = '';
before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-shares-'));
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

/** A path that does not exist yet, below the folder of this run (test helper). */
const fresh = async (): Promise<string> => join(await mkdtemp(join(root, 'w-')), 'new');

/**
 * What: Makes a folder with the given files.
 * Why: Most tests are one folder and what is found in it.
 * Security/quality: Existing files are never replaced ("wx").
 */
async function folderWith(files: Readonly<Record<string, string>>): Promise<string> {
  const dir = await fresh();
  await mkdir(dir);
  for (const [name, text] of Object.entries(files)) {
    await mkdir(dirname(join(dir, name)), { recursive: true });
    await writeFile(join(dir, name), text, { flag: 'wx' });
  }
  return dir;
}

/** The same files in memory (test helper). */
const inMemory = (files: Readonly<Record<string, string>>): Map<string, Uint8Array> => new Map(Object.entries(files).map(([name, text]) => [name, new TextEncoder().encode(text)]));

/**
 * What: Searches the files on disk and in memory and wants the same result.
 * Why: Captures are searched in memory, cases on disk; one rule for both.
 * Security/quality: The folder must be unchanged afterwards.
 */
async function both(files: Readonly<Record<string, string>>): Promise<ShareSearch> {
  const dir = await folderWith(files);
  const untouched = await treeOf(dir);
  const found = await search(dir);
  assert.deepEqual(await treeOf(dir), untouched, 'the search only reads');
  assert.deepEqual(await searchIn(inMemory(files)), found, 'the same in memory');
  return found;
}

/** The numbers of each group (test helper). */
const counts = (found: ShareSearch): unknown[] => found.groups.map((g) => [g.parts, g.needed, g.enough]);

describe('what counts as a key share', () => {
  it('is told by the content, in both versions, whatever the name and also in hidden folders', async () => {
    const [caseId, key1, key2] = ['11111111-2222-4333-8444-555555555555', '1'.repeat(64), '2'.repeat(64)];
    const found = await both({
      'holiday.txt': textOf(share({ caseId, sharedRecipientSha256: key1 }, 1)),
      '.hidden/deep/.er/no-ending': textOf(share({ caseId, caseKeySha256: key2 })),
      'readme.json': textOf({ title: 'print-to-pdf/case-key-share' }),
    });
    assert.deepEqual(found, {
      ...NOTHING,
      groups: [
        { caseId, keySha256: key1, parts: 1, needed: 2, enough: false, files: ['holiday.txt'] },
        { caseId, keySha256: key2, parts: 1, needed: 2, enough: false, files: ['.hidden/deep/.er/no-ending'] },
      ],
    });
    assert.equal(await foundNone(found), false);
  });

  it('is found up to exactly 64 KiB and not in a larger file', async () => {
    // Spaces after the value leave the JSON the same.
    const [fits, over] = [textOf(share()).padEnd(LIMIT), textOf(share()).padEnd(LIMIT + 1)];
    assert.deepEqual([Buffer.byteLength(fits), Buffer.byteLength(over)], [65_536, 65_537]);
    const found = await both({ 'fits.json': fits, 'over.json': over });
    assert.deepEqual(found.groups.map((g) => g.files), [['fits.json']]);
    assert.deepEqual([found.lookalikes, found.unsearched], [[], []], 'the larger one is not reported');
  });

  it('is nothing that is not JSON or names another schema', async () => {
    const whole = textOf(share());
    const files = {
      'cut.json': whole.slice(0, -5),
      'twice.json': `${whole}${whole}`,
      'text.txt': `Here is my share: ${whole}`,
      'longer.json': textOf(share({ schema: 'print-to-pdf/case-key-shares' })),
      'upper.json': textOf(share({ schema: 'Print-to-PDF/case-key-share' })),
      'listed.json': textOf(share({ schema: ['print-to-pdf/case-key-share'] })),
      'null.json': 'null',
      'number.json': '7',
      'list.json': '[]',
      'empty.json': '',
    };
    const found = await both(files);
    assert.deepEqual(found, NOTHING);
    assert.equal(await foundNone(found), true);
  });

  it('is never one with an empty share', async () => {
    assert.deepEqual(await both({ 'a.json': textOf(share({ share: '' })) }), NOTHING);
  });

  it('only looks like one if its identifier, its number or its hash is not valid', async () => {
    const hash = someHash();
    const bad: Readonly<Record<string, Record<string, unknown>>> = {
      'id-word.json': share({ caseId: 'my-case' }),
      'id-longer.json': share({ caseId: `${randomUUID()}0` }),
      'id-path.json': share({ caseId: `../${randomUUID()}` }),
      'id-none.json': share({ caseId: undefined }),
      'id-number.json': share({ caseId: 7 }),
      // The value of a share in a field that is otherwise shown.
      'id-value.json': share({ caseId: shareValue() }),
      'k-one.json': share({ k: 1 }),
      'k-256.json': share({ k: 256 }),
      'k-half.json': share({ k: 2.5 }),
      'k-text.json': share({ k: '2' }),
      'k-none.json': share({ k: undefined }),
      'hash-short.json': share({ caseKeySha256: hash.slice(1) }),
      'hash-long.json': share({ caseKeySha256: `${hash}0` }),
      'hash-letter.json': share({ caseKeySha256: `g${hash.slice(1)}` }),
      'hash-line.json': share({ caseKeySha256: `${hash}\n` }),
      'hash-none.json': share({ caseKeySha256: undefined }),
      'hash-value.json': share({ caseKeySha256: shareValue() }),
      'hash-v1.json': share({ sharedRecipientSha256: hash.slice(1) }, 1),
    };
    const found = await both(Object.fromEntries(Object.entries(bad).map(([name, value]) => [name, textOf(value)])));
    assert.deepEqual(found, { ...NOTHING, lookalikes: Object.keys(bad).sort() });
    assert.equal(await foundNone(found), false);
  });

  it('may need from 2 up to 255 shares', async () => {
    const [low, high] = ['3'.repeat(64), '4'.repeat(64)];
    const caseId = randomUUID();
    const found = await both({ 'low.json': textOf(share({ caseId, caseKeySha256: low, k: 2 })), 'high.json': textOf(share({ caseId, caseKeySha256: high, k: 255, n: 255 })) });
    assert.deepEqual([found.groups.map((g) => [g.keySha256, g.needed]), found.lookalikes], [[[low, 2], [high, 255]], []]);
  });
});

describe('how key shares are counted', () => {
  it('the same share twice is one, and another share with the same number is a second', async () => {
    const same = share();
    const twice = { 'a.json': textOf(same), 'copy/b.json': JSON.stringify(same, null, 2) };
    const once = await both(twice);
    assert.deepEqual(counts(once), [[1, 2, false]]);
    assert.deepEqual(once.groups[0]?.files, ['a.json', 'copy/b.json'], 'both files are named');
    // Only the number differs, so it is still the same share.
    assert.deepEqual(counts(await both({ ...twice, 'c.json': textOf({ ...same, index: 2 }) })), [[1, 2, false]]);
    assert.deepEqual(counts(await both({ ...twice, 'c.json': textOf({ ...same, share: shareValue() }) })), [[2, 2, true]]);
  });

  it('they are enough from the needed number on, and the smallest number named counts', async () => {
    const one = share({ k: 3, n: 5 });
    const more = (k: number): string => textOf({ ...one, k, share: shareValue() });
    const two = { 'a.json': textOf(one), 'b.json': more(3) };
    assert.deepEqual(counts(await both(two)), [[2, 3, false]]);
    assert.deepEqual(counts(await both({ ...two, 'c.json': more(3) })), [[3, 3, true]]);
    assert.deepEqual(counts(await both({ ...two, 'c.json': more(4) })), [[3, 3, true]]);
    assert.deepEqual(counts(await both({ 'a.json': textOf(one), 'b.json': more(2) })), [[2, 2, true]]);
    assert.deepEqual(counts(await both({ 'a.json': more(2), 'b.json': textOf(one) })), [[2, 2, true]], 'in either order');
  });

  it('those of two keys or two cases are never added up', async () => {
    const [caseA, caseB, key1, key2] = [randomUUID(), randomUUID(), someHash(), someHash()];
    const found = await both({
      'a1.json': textOf(share({ caseId: caseA, caseKeySha256: key1 })),
      'a2.json': textOf(share({ caseId: caseA, caseKeySha256: key2 })),
      'b1.json': textOf(share({ caseId: caseB, caseKeySha256: key1 })),
    });
    assert.deepEqual(counts(found), [[1, 2, false], [1, 2, false], [1, 2, false]]);
    assert.deepEqual(new Set(found.groups.map((g) => `${g.caseId} ${g.keySha256}`)), new Set([`${caseA} ${key1}`, `${caseA} ${key2}`, `${caseB} ${key1}`]));
  });
});

/**
 * What: Makes a link, or skips the test where the system does not allow it.
 * Why: On Windows a link to a file needs a right most accounts do not have;
 *   a folder can be linked without it ("junction").
 * Security/quality: Only a missing right skips; any other error fails.
 */
async function link(t: TestContext, target: string, at: string, kind: 'file' | 'junction'): Promise<boolean> {
  try {
    await symlink(target, at, kind);
    return true;
  } catch (error) {
    if (!WINDOWS || (error as NodeJS.ErrnoException).code !== 'EPERM') throw error;
    t.diagnostic('this account may not make a link to a file');
    return false;
  }
}

describe('what the search does not read', () => {
  it('follows no link to a file or a folder, also not in a circle', { timeout: 30_000 }, async (t) => {
    const outside = await folderWith({ 'one.json': textOf(share()), 'sub/two.json': textOf(share()) });
    const dir = await folderWith({ 'sub/own.json': textOf(share()) });
    await link(t, join(outside, 'one.json'), join(dir, 'file-link.json'), 'file');
    await link(t, outside, join(dir, 'folder-link'), 'junction');
    await link(t, dir, join(dir, 'sub', 'circle'), 'junction');
    const found = await search(dir);
    assert.deepEqual([found.groups.map((g) => g.files), found.lookalikes, found.unsearched], [[['sub/own.json']], [], []]);
  });

  it('does not wait for a pipe', { skip: WINDOWS ? 'no pipes in folders on Windows' : false }, async () => {
    const dir = await folderWith({ 'own.json': textOf(share()) });
    const pipe = join(dir, 'a-pipe.json');
    execFileSync('mkfifo', [pipe]);
    let timer: NodeJS.Timeout | undefined;
    const late = new Promise<'waits'>((resolve) => void (timer = setTimeout(resolve, 5000, 'waits')));
    const searching = search(dir);
    const first = await Promise.race([searching, late]).finally(() => clearTimeout(timer));
    if (first === 'waits') {
      // Opened for writing and closed again, so the reader ends and the
      // process of this test can, too.
      await (await open(pipe, constants.O_RDWR | constants.O_NONBLOCK)).close();
      await searching.catch(() => undefined);
      assert.fail('the search waits for the pipe');
    }
    assert.deepEqual([first.groups.map((g) => g.files), first.lookalikes, first.unsearched], [[['own.json']], [], []]);
  });

  it('names files and folders it cannot read and goes on', { skip: WINDOWS ? 'no such rights on Windows' : process.getuid?.() === 0 ? 'the administrator may read everything' : false }, async () => {
    const dir = await folderWith({ 'a/closed.json': textOf(share()), 'closed/inside.json': textOf(share()), 'z/own.json': textOf(share()) });
    await chmod(join(dir, 'a', 'closed.json'), 0);
    await chmod(join(dir, 'closed'), 0);
    try {
      const found = await search(dir);
      assert.deepEqual([found.groups.map((g) => g.files), found.lookalikes, found.unsearched], [[['z/own.json']], [], ['a/closed.json', 'closed']]);
      await rm(join(dir, 'z'), { recursive: true });
      const only = await search(dir);
      assert.deepEqual(only, { ...NOTHING, unsearched: ['a/closed.json', 'closed'] });
      assert.equal(await foundNone(only), true, 'not searched is not found');
    } finally {
      await chmod(join(dir, 'closed'), 0o700);
    }
  });

  it('gives names without control characters', { skip: WINDOWS ? 'no such names on Windows' : false }, async () => {
    const found = await both({
      'li\nne/\u001b[31mred.json': textOf(share()),
      'be\u0007ll\u007f\u009b.json': textOf(share({ k: 1 })),
    });
    assert.deepEqual([found.groups.map((g) => g.files), found.lookalikes], [[['li?ne/?[31mred.json']], ['be?ll??.json']]);
  });
});

/**
 * What: An unencrypted case with one capture, encrypted for one holder and
 *   two plain shares; any two of the three open it.
 * Why: The search must know the shares the tool really makes.
 * Security/quality: Keys and passphrase of this test only.
 */
async function encrypted(): Promise<{ locked: string; shares: string; caseId: string }> {
  const plain = await fresh();
  const { caseId } = await initOcflCase(plain, {});
  await importCapture(plain, await saveCapture(await fresh()), { copied: true });
  const [locked, shares] = [await fresh(), await fresh()];
  const holder = await identityToRecipient(await generateHybridIdentity());
  const made = await cli(['case', 'encrypt', plain, locked, '--passphrase', 'env:PP', '--shares', '2', '--holder', holder, '--plain-shares', '2', '--shares-out', shares], { PP: PASS });
  assert.equal(made.code, 0, made.text);
  return { locked, shares, caseId };
}

describe('real key shares', () => {
  it('of the current version are found where they were written, and none in the case', async () => {
    const { locked, shares, caseId } = await encrypted();
    const names = (await readdir(shares)).sort();
    const texts = await Promise.all(names.map(async (n) => rememberShare(await readFile(join(shares, n), 'utf8'))));
    const [keySha256] = texts.map((x) => (JSON.parse(x) as { caseKeySha256: string }).caseKeySha256);
    assert.deepEqual(await search(shares), { ...NOTHING, groups: [{ caseId, keySha256, parts: 2, needed: 2, enough: true, files: names }] });
    // The holder's share is in the case, sealed to the holder.
    assert.equal((await readdir(join(locked, 'shares'))).length, 1);
    assert.equal((await checkSeal(locked)).ok, true);
    assert.deepEqual(await search(locked), NOTHING);
  });

  it('of the first version are found once a holder opened them, and none in the case', async () => {
    const { dir, keys } = await unpackSample('format1', await fresh());
    assert.deepEqual(await search(dir), NOTHING);
    const sealed = await readdir(join(dir, 'shares'));
    assert.equal(sealed.length, 3);
    const decrypter = new Decrypter();
    for (const secret of keys.secrets.slice(1)) decrypter.addIdentity(secret);
    const files: Record<string, string> = {};
    for (const [i, name] of sealed.entries()) files[`${i}.json`] = rememberShare(await decrypter.decrypt(new Uint8Array(await readFile(join(dir, 'shares', name))), 'text'));
    const { caseId, sharedRecipientSha256 } = JSON.parse(files['0.json'] as string) as { caseId: string; sharedRecipientSha256: string };
    assert.deepEqual(await both(files), { ...NOTHING, groups: [{ caseId, keySha256: sharedRecipientSha256, parts: 3, needed: 2, enough: true, files: ['0.json', '1.json', '2.json'] }] });
  });
});

/** A share and something that only looks like one, by what they are (test helper). */
const PLANTED = { 'a share': () => share(), 'a lookalike': () => share({ k: 1 }) } as const;

/**
 * What: Wants a refusal because of a key share that names the file; moving a
 *   case has a reason of its own.
 * Why: A refusal for another reason would prove nothing, and the user has to
 *   know which file to take out.
 * Security/quality: The message must not hold the value of the share.
 */
const refusedFor = (file: string, reason: 'key-share' | 'key-share-move' = 'key-share') => (error: unknown): boolean => {
  assertNoShareValue(error);
  assert.ok(error instanceof Error);
  assert.equal((error as Error & { reason?: unknown }).reason, reason, error.message);
  assert.ok(error.message.includes(file), error.message);
  return true;
};

/**
 * What: A case in the older layout with one capture; "planted" is written
 *   into the folder of the capture afterwards.
 * Why: Cases that hold a share already are met when they are moved or opened.
 * Security/quality: The manifest does not list the file, which a check
 *   allows, so the case is whole and only the search can refuse it.
 */
async function olderCase(planted?: Record<string, unknown>): Promise<{ dir: string; folder: string }> {
  const dir = await fresh();
  await initCase(dir, {});
  const capture = await saveCapture(await fresh());
  await addToCase(dir, capture);
  const folder = basename(capture);
  if (planted !== undefined) await writeFile(join(dir, folder, 'notes.txt'), textOf(planted), { flag: 'wx' });
  assert.equal((await checkAnyCase(dir)).ok, true);
  return { dir, folder };
}

/** The keyShares of a result, in a fixed order; undefined where there is none (test helper). */
function keySharesOf(result: object): ShareSearch | undefined {
  const { keyShares } = result as { keyShares?: ShareSearch };
  return keyShares === undefined ? undefined : ordered(keyShares);
}

/** importLegacyCase with the option of "case open" (test helper). */
const importAllowing = (source: string, target: string): Promise<object> => importLegacyCase(source, target, { allowKeyShares: true } as Parameters<typeof importLegacyCase>[2]);

/**
 * What: Puts a share into a capture folder three times under a hidden name:
 *   at the top, in a folder and in a hidden folder. Returns its value.
 * Why: Hidden files of a capture are never stored, so they are no reason to
 *   refuse it.
 * Security/quality: The value is returned so that the test can look for it.
 */
async function hideShareIn(capture: string): Promise<string> {
  const planted = share();
  for (const name of ['.top.json', 'sub/.inside.json', '.hidden/plain.json']) {
    await mkdir(dirname(join(capture, name)), { recursive: true });
    await writeFile(join(capture, name), textOf(planted), { flag: 'wx' });
  }
  return planted['share'] as string;
}

/** The files below a folder, hidden ones too, that hold a text (test helper). */
async function filesHolding(dir: string, text: string): Promise<string[]> {
  const files = (await readdir(dir, { withFileTypes: true, recursive: true })).filter((e) => e.isFile()).map((e) => join(e.parentPath, e.name));
  assert.ok(files.length > 0);
  const holds = await Promise.all(files.map(async (f) => (await readFile(f, 'utf8')).includes(text)));
  return files.filter((_, i) => holds[i]);
}

describe('taking a capture with a key share into a case', () => {
  it('succeeds for a hidden share, which is not stored', async () => {
    const dir = await fresh();
    await initOcflCase(dir, {});
    const capture = await saveCapture(await fresh());
    const value = await hideShareIn(capture);
    assert.equal((await filesHolding(capture, value)).length, 3);
    await importCapture(dir, capture, { copied: true });
    assert.equal((await readOcflCase(dir)).members.length, 1);
    assert.deepEqual(await filesHolding(dir, value), []);
    const check = await checkAnyCase(dir);
    assert.deepEqual([check.ok, Object.hasOwn(check, 'keyShares')], [true, false]);
  });

  it('succeeds for a hidden share, or one beside the captures, when an older case is moved, and neither is stored', async () => {
    const { dir, folder } = await olderCase();
    const hidden = await hideShareIn(join(dir, folder));
    const loose = share();
    await writeFile(join(dir, 'loose.json'), textOf(loose));
    const target = await fresh();
    const made = await importLegacyCase(dir, target);
    assert.deepEqual([made.members, Object.hasOwn(made, 'keyShares')], [1, false]);
    for (const value of [hidden, loose['share'] as string]) {
      assert.notDeepEqual(await filesHolding(dir, value), []);
      assert.deepEqual(await filesHolding(target, value), []);
    }
    assert.equal((await checkAnyCase(target)).ok, true);
  });

  for (const [what, planted] of Object.entries(PLANTED)) {
    it(`is refused for ${what} before anything is written`, async () => {
      const dir = await fresh();
      await initOcflCase(dir, {});
      const capture = await saveCapture(await fresh());
      await writeFile(join(capture, 'notes.txt'), textOf(planted()), { flag: 'wx' });
      const [caseBefore, captureBefore] = [await treeOf(dir), await treeOf(dirname(capture))];
      await assert.rejects(importCapture(dir, capture, { copied: true }), refusedFor('notes.txt'));
      assert.deepEqual([await treeOf(dir), await treeOf(dirname(capture))], [caseBefore, captureBefore]);
      // Without the file the same capture is taken in.
      await rm(join(capture, 'notes.txt'));
      await importCapture(dir, capture, { copied: true });
      assert.equal((await readOcflCase(dir)).members.length, 1);
    });

    it(`is refused for ${what} when an older case is moved, before anything is written`, async () => {
      const { dir } = await olderCase(planted());
      const source = await treeOf(dir);
      const empty = await fresh();
      await mkdir(empty);
      for (const target of [await fresh(), empty]) {
        const [targetBefore, besideBefore] = [await treeOf(target), await treeOf(dirname(target))];
        await assert.rejects(importLegacyCase(dir, target), refusedFor('notes.txt', 'key-share-move'));
        assert.deepEqual([await treeOf(target), await treeOf(dirname(target)), await treeOf(dir)], [targetBefore, besideBefore, source]);
      }
    });
  }

  it('is refused for one in the private record of a capture when an older case is moved, before anything is written', async () => {
    const { dir, folder } = await olderCase();
    await writeFile(join(dir, `${folder}_private.json`), textOf(share()), { flag: 'wx' });
    assert.equal((await checkAnyCase(dir)).ok, true, 'only the search can refuse it');
    const source = await treeOf(dir);
    const target = await fresh();
    await assert.rejects(importLegacyCase(dir, target), refusedFor(`${folder}_private.json`, 'key-share-move'));
    assert.deepEqual([await treeOf(target), await treeOf(dir)], ['not there', source]);
  });

  it('is refused by "case add" and "case migrate" as well', async () => {
    const { dir } = await olderCase(share());
    const target = await fresh();
    const moved = await cli(['case', 'migrate', dir, target]);
    assert.notEqual(moved.code, 0);
    assert.equal(await treeOf(target), 'not there');
    const plain = await fresh();
    await initOcflCase(plain, {});
    const capture = await saveCapture(await fresh());
    await writeFile(join(capture, 'notes.txt'), textOf(share()), { flag: 'wx' });
    const untouched = await treeOf(plain);
    assert.notEqual((await cli(['case', 'add', plain, capture])).code, 0);
    assert.deepEqual(await treeOf(plain), untouched);
  });

  it('succeeds when it is allowed, and the result says what was found', async () => {
    const planted = share();
    const { dir, folder } = await olderCase(planted);
    const target = await fresh();
    const found = keySharesOf(await importAllowing(dir, target));
    assert.ok(found !== undefined, 'the result has keyShares');
    assert.deepEqual(found.groups.map((g) => [g.caseId, g.keySha256, g.parts, g.needed, g.enough]), [[planted['caseId'], planted['caseKeySha256'], 1, 2, false]]);
    assert.ok([...found.captures, ...found.groups.flatMap((g) => g.files)].some((x) => x.split('/').includes(folder)), 'the capture is named');
    assert.equal((await checkAnyCase(target)).ok, true);
  });

  it('is not mentioned when a case without one is moved, allowed or not', async () => {
    const { dir } = await olderCase();
    for (const made of [await importLegacyCase(dir, await fresh()), await importAllowing(dir, await fresh())]) assert.equal(Object.hasOwn(made, 'keyShares'), false);
  });

  it('does not keep an encrypted case that holds one from being opened', async () => {
    const { dir } = await olderCase(share());
    const [locked, opened] = [await fresh(), await fresh()];
    const { encryptCase } = await import('../src/casecrypt.ts');
    await encryptCase(dir, locked, { recipients: [], passphrase: PASS });
    const done = await cli(['case', 'open', locked, opened, '--passphrase', 'env:PP'], { PP: PASS });
    assert.equal(done.code, 0, done.text);
    assert.equal((await readOcflCase(opened)).members.length, 1);
  });
});

describe('the check of a case with a key share', () => {
  it('stays OK for one in a stored capture and names the capture', async () => {
    for (const [what, planted] of Object.entries(PLANTED)) {
      const dir = await fresh();
      await initOcflCase(dir, {});
      const [first, second] = [await saveCapture(await fresh(), 1), await saveCapture(await fresh(), 2)];
      for (const c of [first, second]) await importCapture(dir, c, { copied: true });
      // Stored as a step of its own, as no command takes it in.
      const state = await readOcflCase(dir);
      const member = state.members.find((m) => m.folder === basename(second));
      assert.ok(member !== undefined);
      await state.store.commitCapture(member.captureId, new Map([[`${member.folder}/notes.txt`, new TextEncoder().encode(textOf(planted()))]]), new Date());
      const check = await checkAnyCase(dir);
      assert.deepEqual([check.ok, check.storage?.problems], [true, []], what);
      const found = keySharesOf(check);
      assert.ok(found !== undefined, `${what}: the check has keyShares`);
      assert.deepEqual([found.captures, found.groups.length, found.lookalikes.length], [[member.folder], what === 'a share' ? 1 : 0, what === 'a share' ? 0 : 1]);
    }
  });

  it('stays OK for a loose one beside the storage, and in an older case', async () => {
    const dir = await fresh();
    await initOcflCase(dir, {});
    await writeFile(join(dir, 'loose.json'), textOf(share()));
    const older = await olderCase(share());
    for (const [at, file] of [[dir, 'loose.json'], [older.dir, `${older.folder}/notes.txt`]] as const) {
      const check = await checkAnyCase(at);
      assert.equal(check.ok, true);
      assert.deepEqual(keySharesOf(check)?.groups.map((g) => g.files), [[file]]);
    }
    assert.deepEqual(keySharesOf(await checkAnyCase(dir))?.captures, []);
  });

  it('still fails for a loose one in the storage, and names it', async () => {
    const dir = await fresh();
    await initOcflCase(dir, {});
    await writeFile(join(dir, 'ocfl', 'loose.json'), textOf(share()));
    const check = await checkAnyCase(dir);
    assert.equal(check.ok, false);
    assert.match(check.storage?.problems.join('\n') ?? '', /loose\.json: file outside any object/u);
    const found = keySharesOf(check);
    assert.deepEqual([found?.groups.map((g) => g.files), found?.captures], [[['ocfl/loose.json']], []]);
  });

  it('says nothing for a case without one', async () => {
    const dir = await fresh();
    await initOcflCase(dir, {});
    await importCapture(dir, await saveCapture(await fresh()), { copied: true });
    for (const at of [dir, (await olderCase()).dir]) {
      const check = await checkAnyCase(at);
      assert.deepEqual([check.ok, Object.hasOwn(check, 'keyShares')], [true, false]);
    }
  });

  it('names what could not be searched and stays OK', { skip: WINDOWS ? 'no such rights on Windows' : process.getuid?.() === 0 ? 'the administrator may read everything' : false }, async () => {
    const dir = await fresh();
    await initOcflCase(dir, {});
    await writeFile(join(dir, 'closed.json'), textOf(share()));
    await chmod(join(dir, 'closed.json'), 0);
    const check = await checkAnyCase(dir);
    assert.equal(check.ok, true);
    assert.deepEqual(keySharesOf(check), { ...NOTHING, unsearched: ['closed.json'] });
  });
});
