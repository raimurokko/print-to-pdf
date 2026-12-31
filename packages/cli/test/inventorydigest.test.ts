/**
 * What: Tests a stored object whose new inventory is in place while the file
 *   with its hash is still the old one, as a run leaves it that is cut short
 *   between the two: readers report it, the next writer finishes it, and
 *   nothing else that looks similar is ever finished.
 * Why: Without finishing, a power cut at that moment would lock the case for
 *   good. Finishing too much would give a changed inventory a fitting hash.
 * Security/quality: The whole object is listed with hashes before and after
 *   every step. One run is really killed, in a process of its own.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { cp, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { setTimeout as pause } from 'node:timers/promises';
import { ocflDigest, ocflObjectPath, sidecarText } from '@print-to-pdf/core';
import * as ocfl from '../src/ocfl.ts';
import { cutBack, killedAt } from './support/cutshort.ts';
import { treeOf } from './support/keyshares.ts';

const { addVersion, checkStorageRoot, initStorageRoot, readObject, withObjectLock } = ocfl;
const ID = 'urn:uuid:51111111-2222-4333-8444-555555555555';

/** Moments of adding a version a test can hook into. */
interface Steps {
  mayExist?(): void;
  moved?(): Promise<void>;
  inventoryPlaced?(): Promise<void>;
}

/** A storage root with one object, and its staging folder. */
interface Store {
  readonly base: string;
  readonly root: string;
  readonly staging: string;
  readonly object: string;
}

let root = '';
before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-digest-'));
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

/**
 * What: Finishes a version cut short, through the function of the tool.
 * Why: Looked up at each call, so a missing function fails only the tests
 *   that need it.
 * Security/quality: No other function takes its place.
 */
const finish = (s: Store): Promise<boolean> => (ocfl as unknown as { finishVersion(root: string, id: string, staging: string): Promise<boolean> }).finishVersion(s.root, ID, s.staging);

/** Adds a version with one new file, with hooks if given (test helper). */
const add = (s: Store, path: string, steps?: Steps): Promise<unknown> =>
  (addVersion as unknown as (root: string, id: string, files: ReadonlyMap<string, Uint8Array>, now: Date, staging: string, expectHead?: string | null, steps?: Steps) => Promise<unknown>)(s.root, ID, new Map([[path, new TextEncoder().encode(path)]]), new Date(), s.staging, undefined, ...(steps === undefined ? [] : [steps]));

/** The paths of a store in a folder (test helper). */
const storeAt = async (base: string): Promise<Store> => ({ base, root: join(base, 'ocfl'), staging: join(base, '.st'), object: join(base, 'ocfl', ...(await ocflObjectPath(ID)).split('/')) });

/** A whole storage root whose object has a number of versions (test helper). */
async function whole(versions: number): Promise<Store> {
  const s = await storeAt(await mkdtemp(join(root, 's-')));
  await initStorageRoot(s.root);
  for (let n = 1; n <= versions; n += 1) await add(s, `${n}.txt`);
  return s;
}

const inventory = (s: Store, version = ''): string => join(s.object, version, 'inventory.json');
const hashFile = (s: Store, version = ''): string => join(s.object, version, 'inventory.json.sha256');

/**
 * What: Puts an object by hand into the state of a run cut short: the hash
 *   file at the top is the one of the version before, or missing if there
 *   is none.
 * Why: The rules can then be tested without the hooks. That this is the
 *   state a real run leaves is compared below.
 * Security/quality: Changes only the one file.
 */
async function cutShort(versions: number): Promise<Store> {
  const s = await whole(versions);
  await cutBack(s.object, 'hash old');
  return s;
}

/** The object without the two files at its top that a finished step replaces (test helper). */
const versionsOf = async (s: Store): Promise<string[]> => ((await treeOf(s.object)) as string[]).filter((l) => !l.startsWith('inventory.json'));

/**
 * What: Wants the object reported by the check, and nothing changed by
 *   readers. With "versions" it reads as its newest version, which is whole;
 *   without, it cannot be read.
 * Why: A check that repaired the case would hide what it is asked about.
 * Security/quality: Compares the staging folder as well.
 */
async function readersReport(s: Store, versions?: number): Promise<void> {
  const untouched = await treeOf(s.base);
  if (versions === undefined) await assert.rejects(readObject(s.root, ID, s.staging), /inventory/u);
  else assert.deepEqual(await readObject(s.root, ID, s.staging), JSON.parse(await readFile(inventory(s, `v${versions}`), 'utf8')), 'the newest version is read');
  const check = await checkStorageRoot(s.root);
  assert.equal(check.ok, false);
  assert.match(check.problems.join('\n'), /inventory/u);
  assert.deepEqual(await treeOf(s.base), untouched, 'readers change nothing');
}

/** Wants a whole object with this many versions (test helper). */
async function isWhole(s: Store, versions: number): Promise<void> {
  assert.deepEqual((await checkStorageRoot(s.root)).problems, []);
  assert.equal((await readObject(s.root, ID, s.staging))?.head, `v${versions}`);
}

/**
 * What: Wants a cut short object reported, then finished with "true", and
 *   whole afterwards with every version as it was.
 * Why: The same for each way of being cut short.
 * Security/quality: A second call must find nothing left to do.
 */
async function isFinished(s: Store, versions: number): Promise<void> {
  await readersReport(s, versions);
  const stored = await versionsOf(s);
  assert.equal(await finish(s), true);
  await isWhole(s, versions);
  assert.deepEqual(await versionsOf(s), stored, 'no byte of a version changed');
  assert.equal(await finish(s), false, 'nothing left to do');
}

describe('a version whose hash file was not yet replaced', () => {
  for (const versions of [1, 2, 3]) {
    it(`is reported by readers and finished by finishVersion (version ${versions})`, async () => {
      await isFinished(await cutShort(versions), versions);
    });

    it(`does not stop the next version, also without finishVersion (version ${versions})`, async () => {
      const s = await cutShort(versions);
      const stored = await versionsOf(s);
      await add(s, 'next.txt');
      await isWhole(s, versions + 1);
      const now = new Set(await versionsOf(s));
      assert.deepEqual(stored.filter((l) => !now.has(l)), [], 'no byte of a version changed');
    });

    it(`is what a run leaves that fails at that step (version ${versions})`, async () => {
      const s = await whole(versions - 1);
      const reached: string[] = [];
      const failing = add(s, `${versions}.txt`, {
        mayExist: () => void reached.push('mayExist'),
        moved: async () => {
          reached.push('moved');
          assert.notEqual(await readFile(inventory(s), 'utf8').catch(() => ''), await readFile(inventory(s, `v${versions}`), 'utf8'), 'the version is there, the inventory is still the old one');
        },
        inventoryPlaced: async () => {
          reached.push('inventoryPlaced');
          throw new Error('stopped here');
        },
      });
      await assert.rejects(failing, /stopped here/u);
      assert.deepEqual(reached, ['mayExist', 'moved', 'inventoryPlaced']);
      assert.equal(await readFile(inventory(s), 'utf8'), await readFile(inventory(s, `v${versions}`), 'utf8'));
      assert.equal(await readFile(hashFile(s), 'utf8').catch(() => 'none'), versions === 1 ? 'none' : await readFile(hashFile(s, `v${versions - 1}`), 'utf8'));
      await isFinished(s, versions);
    });
  }

  it('is finished, too, when there is no hash file at all, although there was a version before', async () => {
    for (const versions of [2, 3]) {
      const s = await cutShort(versions);
      await rm(hashFile(s));
      await isFinished(s, versions);
    }
  });

  it('is finished, too, when the run failed before the inventory was replaced', async () => {
    const s = await whole(1);
    await assert.rejects(add(s, '2.txt', { moved: () => Promise.reject(new Error('stopped here')) }), /stopped here/u);
    // The new version is whole and is read; only the check tells.
    const untouched = await treeOf(s.base);
    assert.equal((await readObject(s.root, ID, s.staging))?.head, 'v2');
    assert.match((await checkStorageRoot(s.root)).problems.join('\n'), /v2: does not belong/u);
    assert.deepEqual(await treeOf(s.base), untouched, 'readers change nothing');
    const stored = await versionsOf(s);
    assert.equal(await finish(s), true);
    await isWhole(s, 2);
    assert.deepEqual(await versionsOf(s), stored, 'no byte of a version changed');
    assert.equal(await finish(s), false, 'nothing left to do');
  });

  it('is what a killed run leaves, and is finished once its lock is old', { timeout: 60_000 }, async () => {
    const s = await whole(1);
    const content = await mkdtemp(join(root, 'n-'));
    await writeFile(join(content, '2.txt'), '2.txt');
    await killedAt({ root: s.root, id: ID, staging: s.staging, content, now: new Date().toISOString(), step: 'inventoryPlaced' });
    assert.equal(await readFile(hashFile(s), 'utf8'), await readFile(hashFile(s, 'v1'), 'utf8'));
    await isFinished(s, 2);
  });
});

/** What may have happened to the object besides being cut short; each must stop the finishing. */
const CHANGES: Readonly<Record<string, (s: Store) => Promise<void>>> = {
  'the inventory at the top has one space more': async (s) => writeFile(inventory(s), `${await readFile(inventory(s), 'utf8')} `),
  'the inventory at the top names another time': async (s) => writeFile(inventory(s), (await readFile(inventory(s), 'utf8')).replace(/"created": "\d{4}/u, '"created": "1999')),
  'the hash file of the version is wrong': async (s) => writeFile(hashFile(s, 'v2'), sidecarText('0'.repeat(64))),
  'the hash file of the version is gone': (s) => rm(hashFile(s, 'v2')),
  'the inventory of the version has one space more': async (s) => writeFile(inventory(s, 'v2'), `${await readFile(inventory(s, 'v2'), 'utf8')} `),
  'the inventory of the version has one space more and a fitting hash': async (s) => {
    const text = `${await readFile(inventory(s, 'v2'), 'utf8')} `;
    await writeFile(inventory(s, 'v2'), text);
    await writeFile(hashFile(s, 'v2'), sidecarText(await ocflDigest(text)));
  },
  'the newest inventory leaves out a file of the version before, with fitting hashes': async (s) => {
    const told = JSON.parse(await readFile(inventory(s, 'v2'), 'utf8')) as { versions: Record<string, { state: Record<string, string[]> }> };
    const state = told.versions['v2']?.state as Record<string, string[]>;
    const digest = Object.keys(state).find((d) => state[d]?.includes('1.txt'));
    assert.ok(digest !== undefined, 'the version holds the earlier file');
    delete state[digest];
    const text = `${JSON.stringify(told, null, 2)}\n`;
    // The top fits the version, so only the missing file is left to notice.
    for (const at of ['v2', '']) await writeFile(inventory(s, at), text);
    await writeFile(hashFile(s, 'v2'), sidecarText(await ocflDigest(text)));
  },
  'a third version holds the inventory of the second one, with its fitting hash': (s) => thirdLikeSecond(s),
};

/**
 * What: Adds a folder "v3" whose inventory and hash file are the ones of v2.
 * Why: Each file is valid and fits the other; only the version it names as
 *   the newest does not fit the folder it lies in.
 * Security/quality: Changes nothing that was there before.
 */
async function thirdLikeSecond(s: Store): Promise<void> {
  await mkdir(join(s.object, 'v3'));
  await cp(inventory(s, 'v2'), inventory(s, 'v3'));
  await cp(hashFile(s, 'v2'), hashFile(s, 'v3'));
}

/**
 * What: What may be in the place of the hash file at the top that no stopped
 *   run leaves there, while the inventory itself is right. Each says if it
 *   could be made; "versions" is how many the object has.
 * Why: The file is renamed into place, so a stop leaves the one of the version
 *   before, or none. Anything else was put there by someone.
 * Security/quality: One link leads to the very bytes a stopped run would
 *   leave, so only the link itself gives it away.
 */
const NOT_LEFT: Readonly<Record<string, (s: Store, versions: number) => Promise<boolean>>> = {
  'text that is no hash': async (s) => writeFile(hashFile(s), 'not a hash\n').then(() => true),
  'the hash of something else': async (s) => writeFile(hashFile(s), sidecarText(await ocflDigest('something else'))).then(() => true),
  'the right hash with a space more': async (s, versions) => writeFile(hashFile(s), `${await readFile(hashFile(s, `v${versions}`), 'utf8')} `).then(() => true),
  'an empty file': async (s) => writeFile(hashFile(s), '').then(() => true),
  'a folder': async (s) => rm(hashFile(s), { force: true }).then(() => mkdir(hashFile(s))).then(() => true),
  'a link that leads nowhere': (s) => linkInstead(s, join(s.base, 'nowhere')),
  'a link to the hash of the version before': async (s, versions) => {
    if (versions === 1) return false;
    return linkInstead(s, await copyOf(hashFile(s, `v${versions - 1}`)));
  },
  'the hash of the version two before': async (s, versions) => {
    if (versions < 3) return false;
    await writeFile(hashFile(s), await readFile(hashFile(s, `v${versions - 2}`)));
    return true;
  },
};

/**
 * What: The same for a run stopped one step earlier: the version is there, but
 *   both files at the top are still the ones of the version before. "reads"
 *   means that the object still reads as that version.
 * Why: The old hash file belongs to the old inventory; with any other one,
 *   nobody can say what happened.
 * Security/quality: One link leads to the very bytes that belong there.
 */
const NOT_LEFT_EARLIER: Readonly<Record<string, { put: (s: Store, versions: number) => Promise<boolean>; reads?: true }>> = {
  'text that is no hash': { put: async (s) => writeFile(hashFile(s), 'not a hash\n').then(() => true) },
  'an empty file': { put: async (s) => writeFile(hashFile(s), '').then(() => true) },
  'no file': {
    // For a first version, this is what a stopped run leaves.
    put: async (s, versions) => versions > 1 && rm(hashFile(s)).then(() => true),
  },
  'the hash of the new version already': { put: async (s, versions) => writeFile(hashFile(s), await readFile(hashFile(s, `v${versions}`))).then(() => true) },
  'a folder': { put: async (s) => rm(hashFile(s), { force: true }).then(() => mkdir(hashFile(s))).then(() => true) },
  'a link that leads nowhere': { put: (s) => linkInstead(s, join(s.base, 'nowhere')) },
  'a link to the right hash': { put: async (s, versions) => versions > 1 && linkInstead(s, await copyOf(hashFile(s))), reads: true },
};

/** A copy of a file, outside any storage (test helper). */
async function copyOf(file: string): Promise<string> {
  const copy = join(await mkdtemp(join(root, 'l-')), 'copy');
  await cp(file, copy);
  return copy;
}

/** Puts a link in the place of a file at the top, the hash file if none is named; false where Windows does not let this user make one (test helper). */
async function linkInstead(s: Store, target: string, file = hashFile(s)): Promise<boolean> {
  await rm(file, { force: true });
  try {
    await symlink(target, file);
    return true;
  } catch (error) {
    if (process.platform !== 'win32' || (error as NodeJS.ErrnoException).code !== 'EPERM') throw error;
    return false;
  }
}

/** The hash file at the top in each of its wrong forms; "old" is what cutShort leaves. */
const TOPS: Readonly<Record<string, (s: Store) => Promise<void>>> = {
  old: async () => undefined,
  missing: (s) => rm(hashFile(s)),
  broken: (s) => writeFile(hashFile(s), 'not a hash\n'),
};

describe('what is never finished', () => {
  /**
   * What: Wants the object left alone by finishVersion and by the next
   *   version, and reported. With "reads", only the check reports it, as the
   *   object still reads as the version before.
   * Why: The same for everything that no stopped run leaves.
   * Security/quality: Compares every byte of the object after each step.
   */
  const staysBroken = async (s: Store, reads = false): Promise<void> => {
    const reported = async (): Promise<void> => {
      if (!reads) return readersReport(s);
      const before = await treeOf(s.base);
      assert.equal((await checkStorageRoot(s.root)).ok, false);
      assert.deepEqual(await treeOf(s.base), before, 'readers change nothing');
    };
    await reported();
    assert.deepEqual(((await checkStorageRoot(s.root)) as { begun?: unknown }).begun, [], 'not taken for a begun step');
    const untouched = await treeOf(s.object);
    // Whether it says "false" or fails is left open; "true" would be wrong.
    assert.equal(typeof (ocfl as Record<string, unknown>)['finishVersion'], 'function', 'finishVersion is there');
    assert.notEqual(await finish(s).catch(() => 'failed'), true);
    assert.deepEqual(await treeOf(s.object), untouched, 'finishVersion changes nothing');
    await assert.rejects(add(s, 'next.txt'), ocfl.OcflError);
    assert.deepEqual(await treeOf(s.object), untouched, 'the next version changes nothing');
    await reported();
  };

  for (const [what, change] of Object.entries(CHANGES)) {
    it(`an object where ${what}`, async () => {
      const made = await cutShort(2);
      for (const top of Object.values(TOPS)) {
        const base = await mkdtemp(join(root, 'c-'));
        await cp(made.base, base, { recursive: true });
        const s = await storeAt(base);
        await change(s);
        await top(s);
        await staysBroken(s);
      }
    });
  }

  for (const [what, put] of Object.entries(NOT_LEFT)) {
    it(`an object with ${what} in the place of the hash file at the top`, async (t) => {
      let made = 0;
      for (const versions of [1, 2, 3]) {
        const s = await cutShort(versions);
        if (!(await put(s, versions))) continue;
        made += 1;
        await staysBroken(s);
      }
      if (made === 0) t.skip('this user may not make links');
    });
  }

  for (const [what, { put, reads }] of Object.entries(NOT_LEFT_EARLIER)) {
    it(`an object with ${what} in the place of the hash file, while the inventory at the top is still the old one`, async (t) => {
      let made = 0;
      for (const versions of [1, 2, 3]) {
        const s = await whole(versions);
        await cutBack(s.object, 'inventory and hash old');
        if (!(await put(s, versions))) continue;
        made += 1;
        await staysBroken(s, reads);
      }
      if (made === 0) t.skip('this user may not make links');
    });
  }

  for (const begun of ['inventory and hash old', 'hash old'] as const) {
    it(`an object whose inventory at the top is a link to the right bytes (${begun})`, async (t) => {
      // Before the first inventory is placed there is nothing to link to.
      for (const versions of begun === 'hash old' ? [1, 2, 3] : [2, 3]) {
        const s = await whole(versions);
        await cutBack(s.object, begun);
        if (!(await linkInstead(s, await copyOf(inventory(s)), inventory(s)))) return t.skip('this user may not make links');
        await staysBroken(s, begun === 'inventory and hash old');
      }
    });
  }

  /** Fields of an earlier version that the newest inventory may tell differently, without any other rule being broken. */
  const RETOLD = { created: '2001-01-01T00:00:00Z', message: 'something else' } as const;
  for (const begun of ['inventory and hash old', 'hash old'] as const) for (const field of ['created', 'message'] as const) {
    it(`an object whose newest inventory names another "${field}" for an earlier version (${begun})`, async () => {
      for (const versions of [2, 3]) for (let earlier = 1; earlier < versions; earlier += 1) {
        const s = await whole(versions);
        const newest = `v${versions}`;
        const text = await readFile(inventory(s, newest), 'utf8');
        const told = JSON.parse(text) as { versions: Record<string, Record<string, unknown>> };
        assert.equal(`${JSON.stringify(told, null, 2)}\n`, text, 'written again, only the field differs');
        (told.versions[`v${earlier}`] as Record<string, unknown>)[field] = RETOLD[field];
        const changed = `${JSON.stringify(told, null, 2)}\n`;
        assert.notEqual(changed, text);
        // The version fits its own hash file, and the top fits the version.
        for (const at of [newest, '']) {
          await writeFile(inventory(s, at), changed);
          await writeFile(hashFile(s, at), sidecarText(await ocflDigest(changed)));
        }
        await cutBack(s.object, begun);
        await staysBroken(s, begun === 'inventory and hash old');
      }
    });
  }

  it('an object whose old inventory at the top was changed before the new one took its place', async () => {
    const made = await whole(2);
    await cutBack(made.object, 'inventory and hash old');
    for (const fitting of [false, true]) {
      const base = await mkdtemp(join(root, 'c-'));
      await cp(made.base, base, { recursive: true });
      const s = await storeAt(base);
      const text = `${await readFile(inventory(s), 'utf8')} `;
      await writeFile(inventory(s), text);
      if (fitting) await writeFile(hashFile(s), sidecarText(await ocflDigest(text)));
      await staysBroken(s);
    }
  });

  it('a whole object with a third version that holds the inventory of the second one', async () => {
    const s = await whole(2);
    await thirdLikeSecond(s);
    await staysBroken(s, true);
  });

  it('an object whose changed inventory at the top has a fitting hash', async () => {
    const s = await whole(2);
    const text = `${await readFile(inventory(s), 'utf8')} `;
    await writeFile(inventory(s), text);
    await writeFile(hashFile(s), sidecarText(await ocflDigest(text)));
    await staysBroken(s);
  });
});

describe('finishing a version and the lock of the object', () => {
  it('waits while another run holds the lock', { timeout: 30_000 }, async () => {
    const s = await cutShort(2);
    const untouched = await treeOf(s.object);
    let first: Promise<unknown> = Promise.resolve();
    await withObjectLock(s.staging, ID, async () => {
      first = finish(s).catch(() => 'failed');
      await pause(400);
      assert.deepEqual(await treeOf(s.object), untouched, 'nothing changes under the lock of another run');
    });
    // The call may have waited or given up; then a new one does it.
    assert.equal((await first) === true || (await finish(s)), true);
    await isWhole(s, 2);
  });

  it('looks again once it has the lock, as the other run may have finished it', { timeout: 30_000 }, async () => {
    const s = await cutShort(2);
    let first: Promise<unknown> = Promise.resolve();
    await withObjectLock(s.staging, ID, async () => {
      first = finish(s).catch(() => 'failed');
      await pause(400);
      await writeFile(hashFile(s), await readFile(hashFile(s, 'v2')));
    });
    assert.notEqual(await first, true, 'it did nothing itself');
    await isWhole(s, 2);
  });

  it('writes nothing for a whole object, not even a lock', async () => {
    for (const versions of [1, 2]) {
      const s = await whole(versions);
      const [untouched, changed] = [await treeOf(s.base), (await stat(s.staging, { bigint: true })).mtimeNs];
      assert.equal(await finish(s), false);
      assert.deepEqual(await treeOf(s.base), untouched);
      // A lock that came and went would have changed the time of its folder.
      assert.equal((await stat(s.staging, { bigint: true })).mtimeNs, changed);
      // Without that folder, a lock would have to make it.
      await rm(s.staging, { recursive: true });
      assert.equal(await finish(s), false);
      assert.equal(await treeOf(s.staging), 'not there');
      // A lock held by another run does not matter either.
      await withObjectLock(s.staging, ID, async () => assert.equal(await Promise.race([finish(s), pause(3000, 'waits')]), false));
    }
  });
});
