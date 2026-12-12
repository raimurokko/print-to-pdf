/**
 * What: Builds the unpacked extension into dist/: bundles the service worker
 *   with the shared core and copies manifest and texts.
 * Why: Chrome loads plain JavaScript files; the core and its PDF library must
 *   be inside the extension, because extensions may not load remote code.
 * Security/quality: The output folder is emptied first, so no stale files are
 *   shipped. No source maps with local paths are written.
 */
import { build } from 'esbuild';
import { cp, readFile, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
// fileURLToPath gives correct paths on Windows too ("C:\\…", not "/C:/…").
import { fileURLToPath } from 'node:url';
import { buildExtractorScript } from '@print-to-pdf/core';

const here = new URL('.', import.meta.url);
const dist = new URL('dist/', here);

await rm(dist, { recursive: true, force: true });
// The page-reading script (Readability, turndown and the shared code) is
// built here from the installed packages and placed into the bundle as a
// constant, because extensions may not load code from elsewhere.
const require = createRequire(import.meta.url);
const extractor = buildExtractorScript(
  await readFile(require.resolve('@mozilla/readability/Readability.js'), 'utf8'),
  await readFile(require.resolve('turndown/lib/turndown.browser.umd.js'), 'utf8'),
);
await build({
  entryPoints: [fileURLToPath(new URL('src/background.ts', here)), fileURLToPath(new URL('src/options.ts', here))],
  outdir: fileURLToPath(dist),
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: 'chrome120',
  legalComments: 'eof',
  define: { __PTP_EXTRACTOR__: JSON.stringify(extractor) },
  logLevel: 'warning',
});
await cp(new URL('static/', here), dist, { recursive: true });
// Licence texts of the libraries placed into the bundle as text, which their
// licences require to be passed on with the code.
const notices = [
  ['Readability (Mozilla)', '@mozilla/readability/LICENSE.md'],
  ['turndown', 'turndown/LICENSE'],
];
let noticeText = 'Third-party components included in this extension\n\n';
for (const [name, file] of notices) {
  noticeText += `=== ${name} ===\n\n${await readFile(require.resolve(file as string), 'utf8')}\n\n`;
}
await writeFile(new URL('THIRD-PARTY-NOTICES.txt', dist), noticeText);
console.log(`Built ${fileURLToPath(dist)}`);
