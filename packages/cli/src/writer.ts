/**
 * What: Writes a PDF and its JSON sidecar into a folder without ever
 *   overwriting an existing file.
 * Why: Saved PDFs may already serve as evidence; a second capture of the same
 *   article must get its own name ("name (1).pdf", "name (2).pdf", ...).
 * Security/quality: Each file is first written under a random temporary name
 *   and then hard-linked to its final name. Linking fails if the name exists,
 *   so the check and the write are one atomic step and a half-written file
 *   never appears under the final name.
 */
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { link, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { evidenceToJson, sidecarFilename, uniqueFilename, type EvidenceRecord } from '@print-to-pdf/core';

/**
 * What: Writes bytes to `folder/name` only if that name is free.
 * Why: Building block for the collision-safe writing described above.
 * Security/quality: Returns false on a name clash instead of overwriting;
 *   the temporary file is always removed. The temporary name starts with a
 *   dot and is random, so it cannot collide with user files.
 */
async function writeIfFree(folder: string, name: string, data: Uint8Array | string): Promise<boolean> {
  const temp = join(folder, `.print-to-pdf-${randomBytes(8).toString('hex')}.tmp`);
  await writeFile(temp, data, { flag: 'wx', mode: 0o644 });
  try {
    await link(temp, join(folder, name));
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'EEXIST') return false;
    throw error;
  } finally {
    await rm(temp, { force: true });
  }
}

/** Names of the files written for one capture. */
export interface WrittenFiles {
  readonly pdfName: string;
  readonly jsonName: string;
}

/**
 * What: Saves a PDF under the first free name and then its JSON record
 *   under the matching sidecar name.
 * Why: The record must name the final PDF file, which is only known after
 *   the collision check; `makeRecord` builds it at that point.
 * Security/quality: A name counts as taken if either the PDF or the sidecar
 *   exists, so a PDF never gets paired with an older record. Gives up after
 *   a small number of races instead of looping.
 */
export async function saveCapture(
  folder: string,
  suggestedName: string,
  pdf: Uint8Array,
  makeRecord: (pdfName: string) => EvidenceRecord,
): Promise<WrittenFiles> {
  const taken = (name: string) => existsSync(join(folder, name)) || existsSync(join(folder, sidecarFilename(name)));
  for (let attempt = 0; attempt < 20; attempt += 1) {
    const pdfName = uniqueFilename(suggestedName, taken);
    if (!(await writeIfFree(folder, pdfName, pdf))) continue;
    const jsonName = sidecarFilename(pdfName);
    if (!(await writeIfFree(folder, jsonName, evidenceToJson(makeRecord(pdfName))))) {
      throw new Error(`File already exists: ${jsonName}`);
    }
    return { pdfName, jsonName };
  }
  throw new Error(`No free file name for ${suggestedName}`);
}
