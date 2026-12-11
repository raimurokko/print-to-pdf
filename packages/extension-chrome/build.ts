/**
 * What: Builds the unpacked extension into dist/: bundles the service worker
 *   with the shared core and copies manifest and texts.
 * Why: Chrome loads plain JavaScript files; the core and its PDF library must
 *   be inside the extension, because extensions may not load remote code.
 * Security/quality: The output folder is emptied first, so no stale files are
 *   shipped. No source maps with local paths are written.
 */
import { build } from 'esbuild';
import { cp, rm } from 'node:fs/promises';

const here = new URL('.', import.meta.url);
const dist = new URL('dist/', here);

await rm(dist, { recursive: true, force: true });
await build({
  entryPoints: [new URL('src/background.ts', here).pathname, new URL('src/options.ts', here).pathname],
  outdir: dist.pathname,
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: 'chrome120',
  legalComments: 'eof',
  logLevel: 'warning',
});
await cp(new URL('static/', here), dist, { recursive: true });
console.log(`Built ${dist.pathname}`);
