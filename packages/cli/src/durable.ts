/**
 * What: Writes a new file, or a folder's entries, so that they are on the
 *   disk and not only in the system's memory.
 * Why: What a journal describes must have survived before the journal does;
 *   otherwise a power cut or a pulled stick leaves a journal that names
 *   files which are not there.
 * Security/quality: New files only, never over an existing name and never
 *   through a link. A folder that cannot be flushed is no error, as not
 *   every system offers it.
 */

import { constants } from 'node:fs';
import { open } from 'node:fs/promises';

/** Opens a folder and nothing else; a pipe under its name is refused at once instead of being waited for. */
const FOLDER_ONLY = constants.O_RDONLY | (constants.O_DIRECTORY ?? 0) | (constants.O_NONBLOCK ?? 0);

/**
 * What: Writes bytes to a new file and forces them to the disk.
 * Why: Used for everything that must be there before the next step starts.
 * Security/quality: Created exclusively (never follows a link), flushed
 *   with fsync, then closed. If it fails, a part of the file may be there;
 *   the caller removes it.
 */
export async function writeDurable(file: string, data: Uint8Array | string): Promise<void> {
  const handle = await open(file, 'wx', 0o644);
  try {
    await handle.writeFile(data);
    await handle.sync();
  } finally {
    await handle.close();
  }
}

/**
 * What: Flushes a folder's entries (names, not contents).
 * Why: A rename is only safe from a power cut once its folder is written.
 * Security/quality: Best effort; never throws and never waits for a pipe
 *   that someone put in the folder's place.
 */
export async function syncFolder(folder: string): Promise<void> {
  const handle = await open(folder, FOLDER_ONLY).catch(() => undefined);
  if (handle === undefined) return;
  await handle.sync().catch(() => undefined);
  await handle.close().catch(() => undefined);
}
