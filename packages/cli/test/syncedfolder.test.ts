/**
 * What: Tests for finding folders kept in step by cloud or sync services
 *   and for the Spotlight rule, and for what each protection level does
 *   with such a folder.
 * Why: At the levels "elevated" and "high-risk" a capture must never land
 *   in such a folder by mistake; at "standard" the person must at least be
 *   told (the note at "standard" is covered by the detection tests and
 *   the message tests).
 * Security/quality: Builds fake home folders in a temporary place, so no
 *   real cloud client is needed; checks that a refusal creates nothing.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { findSyncService, spotlightSkips } from '../src/syncedfolder.ts';
import { run } from '../src/run.ts';

let root = '';
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** A fresh fake home folder (test helper). */
async function home(): Promise<string> {
  if (root === '') root = await mkdtemp(join(tmpdir(), 'ptp-sync-'));
  return mkdtemp(join(root, 'home-'));
}

describe('sync services', () => {
  it('finds iCloud Drive and the macOS cloud storage folder, also for folders not made yet', async () => {
    const h = await home();
    await mkdir(join(h, 'Library', 'Mobile Documents', 'com~apple~CloudDocs', 'Cases'), { recursive: true });
    await mkdir(join(h, 'Library', 'CloudStorage', 'OneDrive-Personal'), { recursive: true });
    assert.equal((await findSyncService(join(h, 'Library', 'Mobile Documents', 'com~apple~CloudDocs', 'Cases', 'new'), h, {}, 'darwin'))?.service, 'iCloud Drive');
    assert.equal((await findSyncService(join(h, 'Library', 'CloudStorage', 'OneDrive-Personal', 'x'), h, {}, 'darwin'))?.service, 'OneDrive');
  });

  it('finds iCloud "Desktop & Documents" only when it is switched on', async () => {
    const h = await home();
    await mkdir(join(h, 'Documents', 'Cases'), { recursive: true });
    assert.equal(await findSyncService(join(h, 'Documents', 'Cases'), h, {}, 'darwin'), undefined);
    await mkdir(join(h, 'Library', 'Mobile Documents', 'com~apple~CloudDocs', 'Documents'), { recursive: true });
    assert.equal((await findSyncService(join(h, 'Documents', 'Cases'), h, {}, 'darwin'))?.service, 'iCloud Drive (Desktop & Documents)');
  });

  it('finds marker files of Dropbox, Nextcloud and Syncthing in the folder or above it', async () => {
    const h = await home();
    for (const [dir, marker, service] of [
      ['Dropbox', '.dropbox', 'Dropbox'],
      ['Nextcloud', '._sync_0a1b2c3d.db', 'Nextcloud/ownCloud'],
      ['Shared', '.stfolder', 'Syncthing'],
    ] as const) {
      await mkdir(join(h, dir, 'deep', 'er'), { recursive: true });
      await writeFile(join(h, dir, marker), '');
      assert.equal((await findSyncService(join(h, dir, 'deep', 'er'), h, {}, 'linux'))?.service, service);
    }
    await mkdir(join(h, 'Plain'), { recursive: true });
    assert.equal(await findSyncService(join(h, 'Plain'), h, {}, 'linux'), undefined);
  });

  it('finds OneDrive on Windows from its variables', async () => {
    const h = await home();
    await mkdir(join(h, 'OneDrive - Org', 'Cases'), { recursive: true });
    assert.equal((await findSyncService(join(h, 'OneDrive - Org', 'Cases'), h, { OneDriveCommercial: join(h, 'OneDrive - Org') }, 'win32'))?.service, 'OneDrive');
  });

  it('knows that Spotlight skips ".noindex" folders', () => {
    assert.ok(spotlightSkips('/Volumes/Data/Evidence.noindex/2026'));
    assert.ok(!spotlightSkips('/Volumes/Data/Evidence/2026'));
  });
});

describe('protection levels and synced folders', () => {
  it('refuses a synced folder above "standard" before anything else happens', async () => {
    const h = await home();
    await mkdir(join(h, 'Dropbox'), { recursive: true });
    await writeFile(join(h, 'Dropbox', '.dropbox'), '');
    const out = join(h, 'Dropbox', 'Cases');
    const list = join(h, 'links.txt');
    await writeFile(list, 'https://example.org/\n');
    const lines: string[] = [];
    const io = { out: (t: string) => lines.push(t), err: (t: string) => lines.push(t) };
    // The refusal comes before any network use, browser start or folder.
    const code = await run(['--profile', 'elevated', '--out', out, '--no-time-sync', '--no-adblock', list], { HOME: h, LANG: 'en_US' }, io);
    assert.equal(code, 2);
    assert.match(lines.join('\n'), /kept in step by Dropbox/u);
    assert.deepEqual(await readdir(join(h, 'Dropbox')), ['.dropbox']);
  });
});
