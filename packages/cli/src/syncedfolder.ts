/**
 * What: Tells whether a folder is kept in step by a cloud or sync service
 *   (iCloud Drive, OneDrive, Dropbox, Google Drive, Box, Nextcloud,
 *   ownCloud, Syncthing), and whether macOS Spotlight is likely to index it.
 * Why: Such services copy every capture to other computers and servers,
 *   outside the person's control: a serious risk for people at risk and
 *   for their sources. Spotlight keeps an index of the text. Depending on
 *   the protection level the tool warns or refuses (see run.ts).
 * Security/quality: Best effort, read-only: known places (iCloud, the macOS
 *   File Provider folder, the OneDrive variables on Windows) and marker
 *   files of sync clients in the folder or above it. Nothing is changed and
 *   nothing leaves the computer. A service that leaves no trace cannot be
 *   seen; the guide says so.
 */
import { readdir, realpath, stat } from 'node:fs/promises';
import { dirname, join, relative, sep } from 'node:path';

/** A sync service found for a folder. */
export interface SyncFinding {
  /** Name of the service, for the message. */
  readonly service: string;
  /** Folder in which the sign was found. */
  readonly where: string;
}

/** Files or folders that sync clients keep in the folders they handle. */
const MARKERS: ReadonlyArray<{ readonly test: (name: string) => boolean; readonly service: string }> = [
  { test: (n) => n === '.dropbox' || n === '.dropbox.cache', service: 'Dropbox' },
  { test: (n) => n === '.stfolder', service: 'Syncthing' },
  { test: (n) => /^\.?_?sync_[0-9a-f]+\.db$/iu.test(n) || n === '.owncloudsync.log' || n === '.nextcloudsync.log', service: 'Nextcloud/ownCloud' },
];

/** Prefixes of folders in ~/Library/CloudStorage (macOS File Provider). */
const CLOUD_STORAGE: ReadonlyArray<readonly [string, string]> = [
  ['OneDrive', 'OneDrive'],
  ['Dropbox', 'Dropbox'],
  ['GoogleDrive', 'Google Drive'],
  ['Box', 'Box'],
  ['pCloud', 'pCloud'],
];

/** True if `child` is `parent` or inside it. */
function inside(child: string, parent: string): boolean {
  const rel = relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !rel.startsWith(sep) && rel !== '..');
}

/**
 * What: Finds the nearest folder that exists, starting at `dir`.
 * Why: The output folder may not exist yet; its parents decide.
 * Security/quality: Resolves links, so a link into a synced folder is seen.
 */
async function nearestExisting(dir: string): Promise<string> {
  let at = dir;
  for (let i = 0; i < 64; i += 1) {
    try {
      if ((await stat(at)).isDirectory()) return await realpath(at);
    } catch {
      // not there yet; try the parent
    }
    const up = dirname(at);
    if (up === at) break;
    at = up;
  }
  return at;
}

/**
 * What: Checks one folder (and its parents) for signs of a sync service.
 * Why: See the module comment.
 * Security/quality: Reads folder listings only; stops at the file system
 *   root; never throws.
 */
export async function findSyncService(dir: string, home: string, env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): Promise<SyncFinding | undefined> {
  const start = await nearestExisting(dir);
  const realHome = await realpath(home).catch(() => home);
  if (platform === 'darwin') {
    const icloud = join(realHome, 'Library', 'Mobile Documents');
    if (inside(start, icloud)) return { service: 'iCloud Drive', where: icloud };
    const storage = join(realHome, 'Library', 'CloudStorage');
    if (inside(start, storage)) {
      const first = relative(storage, start).split(sep)[0] ?? '';
      const known = CLOUD_STORAGE.find(([prefix]) => first.startsWith(prefix));
      return { service: known?.[1] ?? 'cloud storage', where: join(storage, first) };
    }
    // With "Desktop & Documents" in iCloud, these two folders are copied to
    // iCloud Drive, where they then also appear.
    for (const name of ['Desktop', 'Documents']) {
      const folder = join(realHome, name);
      if (!inside(start, folder)) continue;
      const mirrored = await stat(join(icloud, 'com~apple~CloudDocs', name)).then(
        (s) => s.isDirectory(),
        () => false,
      );
      if (mirrored) return { service: 'iCloud Drive (Desktop & Documents)', where: folder };
    }
  }
  if (platform === 'win32') {
    for (const key of ['OneDrive', 'OneDriveConsumer', 'OneDriveCommercial']) {
      const root = env[key];
      if (root === undefined || root === '') continue;
      const real = await realpath(root).catch(() => root);
      if (inside(start.toLowerCase(), real.toLowerCase())) return { service: 'OneDrive', where: root };
    }
  }
  let at = start;
  for (let i = 0; i < 64; i += 1) {
    const names = await readdir(at).catch(() => [] as string[]);
    for (const marker of MARKERS) if (names.some(marker.test)) return { service: marker.service, where: at };
    const up = dirname(at);
    if (up === at) break;
    at = up;
  }
  return undefined;
}

/**
 * What: Tells whether macOS Spotlight leaves a folder out of its index.
 * Why: Spotlight skips folders whose name ends in ".noindex"; that is the
 *   dependable way to keep captures out of the index without system
 *   settings.
 * Security/quality: Name check only; other ways (Spotlight privacy list)
 *   cannot be read reliably and are not claimed.
 */
export function spotlightSkips(dir: string): boolean {
  return dir.split(/[\\/]/u).some((part) => part.toLowerCase().endsWith('.noindex'));
}

/**
 * What: Tells whether the system encrypts its disk (macOS FileVault).
 * Why: In the high-risk level captures are briefly plain text in a working
 *   folder; on SSDs plain text cannot be wiped reliably, so the disk itself
 *   must be encrypted.
 * Security/quality: Runs "fdesetup status" with a fixed argument list and a
 *   short time limit; other systems answer "unknown" (the guide explains
 *   how to check BitLocker or LUKS), never a guess.
 */
export async function diskEncryption(platform: NodeJS.Platform = process.platform): Promise<'on' | 'off' | 'unknown'> {
  if (platform !== 'darwin') return 'unknown';
  const { execFile } = await import('node:child_process');
  return new Promise((resolve) => {
    execFile('fdesetup', ['status'], { timeout: 10_000 }, (error, stdout) => {
      if (error) resolve('unknown');
      else resolve(/FileVault is On/u.test(String(stdout)) ? 'on' : /FileVault is Off/u.test(String(stdout)) ? 'off' : 'unknown');
    });
  });
}
