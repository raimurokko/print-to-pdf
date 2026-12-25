/**
 * Makes sample cases stored in OCFL 1.1 for checking with other tools.
 *
 * What: Writes several cases into the given folder: an empty case, a case
 *   with captures, a chain of custody continued inside the case, a note and
 *   a removal, an older case moved into the new storage, and a case with a
 *   signing key. Each one's
 *   "ocfl/" folder is a storage root.
 * Why: The continuous integration checks these with independent OCFL
 *   validators (ocfl-py and rocfl), so the storage stays readable by tools
 *   other than this one.
 * Security/quality: No network; fixed sample content only; writes only
 *   below the folder it is given, which must be new or empty.
 *
 * Usage: node scripts/ocfl-sample.ts <folder>
 */

import { mkdir, readdir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { addToCase, initCase } from '../packages/cli/src/case.ts';
import { addCustodyEvent } from '../packages/cli/src/custody.ts';
import { importCapture, importLegacyCase, initOcflCase, ocflRecordChainHead, ocflRemoveOrNote } from '../packages/cli/src/ocflcase.ts';
import { saveBundle } from '../packages/cli/src/writer.ts';

const out = resolve(process.argv[2] ?? '');
if (process.argv[2] === undefined) {
  process.stderr.write('Usage: node scripts/ocfl-sample.ts <folder>\n');
  process.exit(2);
}
await mkdir(out, { recursive: true });
// Pins of the signed sample go into the sample folder, never into the
// user's own configuration.
process.env['PRINT_TO_PDF_CONFIG_DIR'] = join(out, '.config');
if ((await readdir(out)).length > 0) {
  process.stderr.write(`${out} is not empty\n`);
  process.exit(2);
}

/** Saves one sample capture with the real writer. */
async function capture(folder: string, n: number): Promise<string> {
  await mkdir(folder, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 15, 9, 0, n));
  const url = `https://example.com/${n}`;
  const c: Capture = {
    pdf: Uint8Array.of(37, 80, 68, 70, n), sha256: '', suggestedName: `p${n}.pdf`, baseName: `Sample${n}`, url, finalUrl: url,
    title: `Sample ${n}`, retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(37, 80, 68, 70, n), notes: [],
    docInfo: buildPdfDocumentInfo({ url, title: `Sample ${n}`, retrievedAt: date, offsetMinutes: 60 }),
    articleBody: `Sample text ${n}.`,
  };
  return (await saveBundle(folder, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } })).folder;
}

await initOcflCase(join(out, 'empty'), { title: 'Empty' });

const full = join(out, 'full');
await initOcflCase(full, { title: 'Full' });
const first = await capture(join(out, 'loose'), 1);
await importCapture(full, first, { copied: true });
await importCapture(full, await capture(join(out, 'loose'), 2), { copied: true });
await addCustodyEvent(join(full, first.split('/').pop() as string), { action: 'handed-over', target: 'Archive' }, new Date(), undefined, ocflRecordChainHead);
await ocflRemoveOrNote(full, 'note', { note: 'checked' });
await ocflRemoveOrNote(full, 'removed', { which: first.split('/').pop() as string, note: 'duplicate' });

const old = join(out, 'old-layout');
await initCase(old, { title: 'Old' });
await addToCase(old, await capture(join(out, 'loose-old'), 3));
await importLegacyCase(old, join(out, 'migrated'));

// A case with a signing key: statements in the log object.
const signed = join(out, 'signed');
await initOcflCase(signed, { title: 'Signed', signingPassphrase: 'sample-signing-passphrase' });
await ocflRemoveOrNote(signed, 'note', { note: 'checked' });

process.stdout.write(`Sample storage roots: ${['empty', 'full', 'migrated', 'signed'].map((n) => join(out, n, 'ocfl')).join(' ')}\n`);
