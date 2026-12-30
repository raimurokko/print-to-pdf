/**
 * What: Gives an unencrypted case a signing key without any statement.
 * Why: Some tests build cases by hand and make the statements themselves,
 *   also ones the tool would never store.
 * Security/quality: Test helper only. The tool never leaves such a case: it
 *   names a key in case.json only after a statement is stored.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { type NewSigningKey, newPlainSigningKey, PLAIN_SIGNING_FILE } from '../../src/plainsign.ts';

/** Writes the key file and case.json, and returns the key (test helper). */
export async function keyWithoutStatement(dir: string, caseId: string, passphrase: string): Promise<NewSigningKey> {
  const key = await newPlainSigningKey(caseId, new Uint8Array(readFileSync(join(dir, 'case.json'))), passphrase);
  mkdirSync(join(dir, 'casekey'), { recursive: true });
  writeFileSync(join(dir, PLAIN_SIGNING_FILE), key.locked, { flag: 'wx' });
  writeFileSync(join(dir, 'case.json'), key.caseJson);
  return key;
}
