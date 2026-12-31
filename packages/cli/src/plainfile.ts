/**
 * Reads ordinary files only.
 *
 * What: One function that gives the bytes of a file, and refuses a link, a
 *   folder, a pipe or a device in its place.
 * Why: Whoever can write into a case can put anything in the place of a file.
 *   Reading a link would take bytes from outside the case for its own, and
 *   reading a pipe would wait for ever.
 * Security/quality: The kind is asked before opening and again of the opened
 *   file, so nothing can be exchanged in between unseen. Windows has neither
 *   of the two flags; there the question before opening decides.
 */

import { constants } from 'node:fs';
import { type FileHandle, lstat, open } from 'node:fs/promises';

/** Said of a link, a folder or a special file in the place of a file. */
export const NOT_PLAIN = 'not an ordinary file (link, folder or special file)';

/**
 * What: The error for a link, a folder or a special file in the place of a file.
 * Why: Callers must tell it from a missing file and from one that cannot be
 *   read, because each needs other advice.
 * Security/quality: Its own class, so nobody has to guess from the words.
 */
export class NotPlainFileError extends Error {
  constructor(path: string) {
    super(`${path}: ${NOT_PLAIN}`);
    this.name = 'NotPlainFileError';
  }
}

/**
 * What: Closes a file that was only read; a fault in doing so is passed over.
 * Why: The bytes are already here, and closing says nothing about them. As an
 *   error it would call a whole file unreadable and hide the first cause.
 * Security/quality: Only for files opened to read; one that is written must
 *   report such a fault, as bytes could be lost.
 */
async function closed(handle: FileHandle): Promise<void> {
  await handle.close().catch(() => undefined);
}

/**
 * What: The bytes of an ordinary file; nothing if it is larger than "limit".
 * Why: See the module comment.
 * Security/quality: Follows no link and never waits for a pipe. A missing
 *   file and every other failure stay the system's own error. With a limit at
 *   most one byte more than it is read, also if the file grows meanwhile;
 *   without one a file of any size is read, because evidence can be large.
 */
export async function readPlainFile(path: string, limit: number): Promise<Uint8Array | undefined>;
export async function readPlainFile(path: string): Promise<Uint8Array>;
export async function readPlainFile(path: string, limit?: number): Promise<Uint8Array | undefined> {
  if (!(await lstat(path)).isFile()) throw new NotPlainFileError(path);
  const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)).catch((error: NodeJS.ErrnoException) => {
    // ELOOP: a link was put in the file's place since.
    throw error.code === 'ELOOP' ? new NotPlainFileError(path) : error;
  });
  try {
    const info = await handle.stat();
    if (!info.isFile()) throw new NotPlainFileError(path);
    if (limit === undefined) return new Uint8Array(await handle.readFile());
    if (info.size > limit) return undefined;
    const buffer = new Uint8Array(limit + 1);
    let length = 0;
    while (length < buffer.length) {
      const { bytesRead } = await handle.read(buffer, length, buffer.length - length, length);
      if (bytesRead === 0) break;
      length += bytesRead;
    }
    return length > limit ? undefined : buffer.subarray(0, length);
  } finally {
    await closed(handle);
  }
}

/**
 * What: The text of an ordinary file.
 * Why: Most small files of a case are text.
 * Security/quality: See readPlainFile.
 */
export async function readPlainText(path: string): Promise<string> {
  return Buffer.from(await readPlainFile(path)).toString('utf8');
}

/**
 * What: The bytes of a file, also through a link.
 * Why: A capture outside a case is the user's own folder; a link in it is the
 *   user's choice. Inside a case links are found first (see caseentries.ts).
 * Security/quality: Never waits for a pipe or reads a device: the opened file
 *   itself is asked for its kind before anything is read.
 */
export async function readFollowed(path: string): Promise<Uint8Array> {
  const handle = await open(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  try {
    if (!(await handle.stat()).isFile()) throw new NotPlainFileError(path);
    return new Uint8Array(await handle.readFile());
  } finally {
    await closed(handle);
  }
}
