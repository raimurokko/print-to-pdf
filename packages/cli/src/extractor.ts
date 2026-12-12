/**
 * What: Loads the page-reading script (Readability and turndown plus our
 *   own code) for the command line.
 * Why: The libraries are plain browser scripts; they are read from the
 *   installed packages and joined into one script by the core.
 * Security/quality: Sources come only from the local node_modules folder
 *   resolved by Node, never from the network; they are read once per run.
 */
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { buildExtractorScript } from '@print-to-pdf/core';

/**
 * What: Builds the extractor script from the installed libraries.
 * Why: One script, injected into every page.
 * Security/quality: Throws if a library is missing, so the caller can say
 *   why article text is not saved.
 */
export async function loadExtractor(): Promise<string> {
  const require = createRequire(import.meta.url);
  const readability = await readFile(require.resolve('@mozilla/readability/Readability.js'), 'utf8');
  const turndown = await readFile(require.resolve('turndown/lib/turndown.browser.umd.js'), 'utf8');
  return buildExtractorScript(readability, turndown);
}
