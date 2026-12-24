/**
 * What: Tests for storing a pin while the file system refuses a step for a
 *   moment or for good.
 * Why: Windows can answer EPERM or EBUSY while a file is being deleted or
 *   scanned. A pin must not get lost over that, and a folder that really
 *   refuses must be named as the reason.
 * Security/quality: The refusals are put in through the file steps of
 *   writePin, so every system tests them; what remains on disk is checked
 *   after each run.
 */
import assert from 'node:assert/strict';
import { mkdtemp, readdir, rm, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { pinAt, readPin, writePin } from '../src/casesign.ts';
import { refusing } from './support/busyfs.ts';

let root = '';
before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-pins-'));
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

const STORE = 'case-pins.json';
const LOCK = `${STORE}.lock`;

/** A fresh pin folder that already holds the pin "old" (test helper). */
async function folder(): Promise<{ dir: string; env: NodeJS.ProcessEnv }> {
  const dir = await mkdtemp(join(root, 'case-'));
  const env = { PRINT_TO_PDF_CONFIG_DIR: dir };
  await writePin('old', [], pinAt('ptp-fp1-old', ['l'], true), env);
  return { dir, env };
}

const pin = pinAt('ptp-fp1-new', ['l'], true);

describe('storing a pin while files are busy', () => {
  for (const code of ['EPERM', 'EBUSY']) {
    for (const name of ['create lock', 'rename', 'remove lock'] as const) {
      it(`waits out a short ${code} at "${name}" and stores the pin`, async () => {
        const { dir, env } = await folder();
        const busy = refusing(code, { [name]: 5 });
        await writePin('new', [], pin, env, false, busy.fs);
        assert.equal(busy.waits(), 5);
        assert.equal((await readPin('new', [], env)).pin?.fingerprint, 'ptp-fp1-new');
        assert.deepEqual(await readdir(dir), [STORE]);
      });
    }

    for (const name of ['create lock', 'rename'] as const) {
      it(`gives up on a lasting ${code} at "${name}", names it and leaves nothing behind`, async () => {
        const { dir, env } = await folder();
        const busy = refusing(code, { [name]: Infinity });
        await assert.rejects(writePin('new', [], pin, env, false, busy.fs), (e: NodeJS.ErrnoException) => e.code === code && !/locked by another run/u.test(e.message));
        assert.ok(busy.waits() > 0 && busy.waits() <= 100, `bounded: ${busy.waits()}`);
        assert.deepEqual(await readdir(dir), [STORE]);
        assert.equal((await readPin('old', [], env)).pin?.fingerprint, 'ptp-fp1-old');
        assert.equal((await readPin('new', [], env)).pin, undefined);
      });
    }
  }

  it('reports any other error at once, without waiting', async () => {
    for (const name of ['create lock', 'create tmp', 'rename'] as const) {
      const { dir, env } = await folder();
      const full = refusing('ENOSPC', { [name]: Infinity });
      await assert.rejects(writePin('new', [], pin, env, false, full.fs), { code: 'ENOSPC' });
      assert.equal(full.waits(), 0, name);
      assert.deepEqual(await readdir(dir), [STORE], name);
    }
  });

  it('waits out a short refusal when it removes the new file after a failed rename', async () => {
    const { dir, env } = await folder();
    const busy = refusing('EPERM', { rename: Infinity, 'remove tmp': 3 });
    await assert.rejects(writePin('new', [], pin, env, false, busy.fs), /refused, rename/u);
    assert.deepEqual(await readdir(dir), [STORE]);
  });

  it('keeps the first error when cleaning up fails as well', async () => {
    const { env } = await folder();
    const busy = refusing('EPERM', { rename: Infinity, 'remove tmp': Infinity, 'remove lock': Infinity });
    await assert.rejects(writePin('new', [], pin, env, false, busy.fs), /refused, rename/u);
  });

  it('counts a stored pin as stored when only the lock stays, and a later run clears it', async () => {
    const { dir, env } = await folder();
    await writePin('new', [], pin, env, false, refusing('EPERM', { 'remove lock': Infinity }).fs);
    assert.equal((await readPin('new', [], env)).pin?.fingerprint, 'ptp-fp1-new');
    assert.deepEqual(await readdir(dir), [STORE, LOCK]);
    const past = new Date(Date.now() - 60_000);
    await utimes(join(dir, LOCK), past, past);
    // Removing the old lock may be refused for a moment too.
    await writePin('later', [], pin, env, false, refusing('EPERM', { 'remove lock': 2 }).fs);
    assert.ok((await readPin('later', [], env)).pin !== undefined);
    assert.deepEqual(await readdir(dir), [STORE]);
  });

  it('says "locked" only for a real lock, and keeps that lock', async () => {
    const { dir, env } = await folder();
    await writeFile(join(dir, LOCK), '1');
    const { fs } = refusing('EPERM', { 'create lock': 3 });
    await assert.rejects(writePin('new', [], pin, env, false, fs), /locked by another run/u);
    assert.deepEqual(await readdir(dir), [STORE, LOCK]);
  });
});
