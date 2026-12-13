/**
 * What: Packs the built extension (packages/extension-chrome/dist) into a
 *   ZIP that is byte-for-byte the same on every computer: files in sorted
 *   order, one fixed time for all entries, no compression.
 * Why: Anyone can rebuild a release from its tag and compare the SHA-256 of
 *   the ZIP with the published one ("reproducible build"). The fixed time
 *   comes from SOURCE_DATE_EPOCH or, if unset, from the time of the current
 *   commit, as the Reproducible Builds project recommends.
 * Security/quality: Only regular files below dist are packed, with names
 *   checked by the ZIP writer (no "..", no absolute paths). Stored without
 *   compression, because compressed output can differ between zlib
 *   versions. Uses only the project's own ZIP writer, no extra tool.
 */
import { execFileSync } from 'node:child_process';
import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildZip, type ZipEntry } from '@print-to-pdf/core';

const root = fileURLToPath(new URL('..', import.meta.url));
const dist = join(root, 'packages', 'extension-chrome', 'dist');

/** All files below a folder, as sorted relative paths with "/" separators. */
async function filesBelow(folder: string): Promise<string[]> {
  const out: string[] = [];
  for (const entry of await readdir(folder, { withFileTypes: true, recursive: true })) {
    if (!entry.isFile() || entry.name === '.DS_Store') continue;
    out.push(relative(folder, join(entry.parentPath, entry.name)).split(sep).join('/'));
  }
  return out.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/**
 * What: The fixed time for all entries.
 * Why: See the module comment.
 * Security/quality: A malformed SOURCE_DATE_EPOCH stops the script rather
 *   than silently using the clock.
 */
function fixedTime(): Date {
  const epoch = process.env['SOURCE_DATE_EPOCH'] ?? execFileSync('git', ['log', '-1', '--format=%ct'], { cwd: root, encoding: 'utf8' }).trim();
  if (!/^\d{1,12}$/u.test(epoch)) throw new Error('SOURCE_DATE_EPOCH must be a number of seconds');
  return new Date(Number(epoch) * 1000);
}

/**
 * What: Writes the ZIP to the path given as the first argument.
 * Why: One command for the local release and the release workflow.
 * Security/quality: Refuses to run without a target path.
 */
async function main(): Promise<void> {
  const target = process.argv[2];
  if (target === undefined) throw new Error('Usage: node scripts/pack-extension.ts <target.zip>');
  const names = await filesBelow(dist);
  if (!names.includes('manifest.json')) throw new Error('Build the extension first (npm run build)');
  const entries: ZipEntry[] = [];
  for (const name of names) entries.push({ name, data: new Uint8Array(await readFile(join(dist, ...name.split('/')))), deflate: false });
  await writeFile(target, await buildZip(entries, fixedTime()));
  console.log(`Packed ${names.length} files into ${target}`);
}

if (import.meta.main) await main();
