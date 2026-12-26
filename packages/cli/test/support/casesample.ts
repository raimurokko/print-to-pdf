/**
 * What: Unpacks a fixed sample case from fixtures/cases and turns its test
 *   keys into the form the commands take.
 * Why: Cases of earlier versions must stay readable; tests of such cases
 *   need the same few steps.
 * Security/quality: Unpacks only into a folder the test names, never into
 *   the repository. The keys are public test keys and protect nothing.
 */
import './ownhome.ts';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import type { CaseKeys } from '../../src/casecrypt.ts';
import { parseSecret } from '../../src/casekeys.ts';
import { readZip } from '../../src/zip.ts';

/** Folder of the sample archives. */
export const SAMPLES = join(import.meta.dirname, '..', 'fixtures', 'cases');

/** The file "test-keys.json" of a sample. */
export interface TestKeys {
  readonly note: string;
  readonly passphrase: string;
  /** Secret keys of people or share holders, as their key files hold them. */
  readonly secrets: readonly string[];
}

/**
 * What: Unpacks a sample into a new folder and returns it with its keys.
 * Why: Every test works on a copy of its own, since many change it.
 * Security/quality: The archive reader refuses names that lead outside, and
 *   nothing that exists is overwritten.
 */
export async function unpackSample(name: string, base: string): Promise<{ dir: string; keys: TestKeys }> {
  for (const [file, data] of readZip(new Uint8Array(await readFile(join(SAMPLES, `${name}.zip`))))) {
    await mkdir(dirname(join(base, file)), { recursive: true });
    await writeFile(join(base, file), data, { flag: 'wx' });
  }
  return { dir: join(base, 'case'), keys: JSON.parse(await readFile(join(base, 'test-keys.json'), 'utf8')) as TestKeys };
}

/**
 * What: Gives the keys of one person or holder in the form the commands take.
 * Why: The samples keep each secret as its key file holds it.
 * Security/quality: Read by the tool's own function; a missing secret is an
 *   error there, never an empty set of keys.
 */
export function personKeys(secret: string | undefined): CaseKeys {
  const k = parseSecret(secret ?? '');
  return { identities: k.pqIdentities ?? [], mceSecretKeys: k.mceSecretKeys ?? [] };
}
