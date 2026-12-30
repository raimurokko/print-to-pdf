/**
 * What: Reads and changes the selector list of a case (selectors.json in the
 *   case folder): list, add and remove terms and identifiers.
 * Why: Each case has its own list of what matters to it; the search and the
 *   case report mark captures that mention an entry.
 * Security/quality:
 *   - Selectors reveal what an investigation is looking for, so the file is
 *     written with mode 0600, inside the case only (never next to it), and
 *     replaced in one step (temporary file, then rename) so a reader never
 *     sees half a list.
 *   - Only plain cases with an intact log are changed; an encrypted case is
 *     refused (open it first). Encrypting the case takes the list along
 *     (as selectors.age, listed in the seal) and opening restores it.
 *   - The list is not part of the evidence: it is a working aid and is not
 *     listed in any manifest or the case log.
 */
import { randomUUID } from 'node:crypto';
import { rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  addSelectors,
  formatIsoWithOffset,
  localOffsetMinutes,
  removeSelectors,
  SELECTORS_FILE,
  SELECTORS_SCHEMA,
  SELECTORS_SCHEMA_VERSION,
  selectorsToJson,
  type Selector,
} from '@print-to-pdf/core';
import { notRealEntries } from './caseentries.ts';
import { readAnyCase } from './caseops.ts';
import { hasEncryptedFiles, isEncryptedCase } from './casecrypt.ts';
import { readCaseSelectors, SearchError } from './search.ts';

/**
 * What: Opens the case and its current list.
 * Why: Every change starts from a checked case.
 * Security/quality: Refuses encrypted folders and damaged logs.
 */
async function current(dir: string): Promise<{ caseId: string; selectors: Selector[] }> {
  if ((await isEncryptedCase(dir)) || (await hasEncryptedFiles(dir))) throw new SearchError('encrypted', dir);
  const found = await notRealEntries(dir);
  if (found.length > 0) throw new SearchError('not-real', found.join(', '));
  let caseId: string;
  try {
    caseId = (await readAnyCase(dir)).caseId;
  } catch (error) {
    throw new SearchError('broken-case', (error as Error).message);
  }
  return { caseId, selectors: await readCaseSelectors(dir, caseId) };
}

/**
 * What: Writes the list in one step.
 * Why: See module comment.
 * Security/quality: Random temporary name created new ("wx"), mode 0600;
 *   removed again if the rename fails.
 */
async function save(dir: string, caseId: string, selectors: readonly Selector[]): Promise<void> {
  const temp = join(dir, `.${SELECTORS_FILE}.${randomUUID()}.tmp`);
  await writeFile(temp, selectorsToJson({ schema: SELECTORS_SCHEMA, schemaVersion: SELECTORS_SCHEMA_VERSION, caseId, selectors }), { flag: 'wx', mode: 0o600 });
  try {
    await rename(temp, join(dir, SELECTORS_FILE));
  } catch (error) {
    await rm(temp, { force: true });
    throw error;
  }
}

/**
 * What: Lists, adds or removes selectors.
 * Why: Entry point of "case selectors".
 * Security/quality: Values are checked and classified in core; unknown
 *   values in "remove" are reported back.
 */
export async function changeSelectors(dir: string, action: 'list' | 'add' | 'remove', values: readonly string[], now = new Date()): Promise<{ selectors: readonly Selector[]; added?: readonly Selector[]; removed?: readonly Selector[]; unknown?: readonly string[] }> {
  const { caseId, selectors } = await current(dir);
  if (action === 'list') return { selectors };
  if (action === 'add') {
    const r = addSelectors(selectors, values, formatIsoWithOffset(now, localOffsetMinutes(now)));
    if (r.added.length > 0) await save(dir, caseId, r.selectors);
    return { selectors: r.selectors, added: r.added };
  }
  const r = removeSelectors(selectors, values);
  if (r.removed.length > 0) await save(dir, caseId, r.selectors);
  return { selectors: r.selectors, removed: r.removed, unknown: r.unknown };
}
