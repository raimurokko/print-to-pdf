/**
 * What: Development script that renders the SVG icons into the PNG sizes the
 *   extension manifest needs (16, 32, 48, 128 px).
 * Why: Chrome requires PNG icons; drawing them from one SVG source keeps all
 *   sizes consistent. Sizes up to 32 px use a simplified drawing that stays
 *   readable in the toolbar.
 * Security/quality: Runs only at development time with the installed Chrome;
 *   the extension itself has no runtime dependency for icons. The SVG is
 *   loaded from a local file, no network access.
 */
import puppeteer from 'puppeteer-core';
import { readFile, writeFile } from 'node:fs/promises';

const here = new URL('..', import.meta.url);
const sizes: ReadonlyArray<[number, string]> = [
  [16, 'icons/icon-small.svg'],
  [32, 'icons/icon-small.svg'],
  [48, 'icons/icon.svg'],
  [128, 'icons/icon.svg'],
];

const browser = await puppeteer.launch({ channel: 'chrome', headless: true });
try {
  const page = await browser.newPage();
  for (const [size, source] of sizes) {
    const svg = await readFile(new URL(source, here), 'utf8');
    await page.setViewport({ width: size, height: size, deviceScaleFactor: 1 });
    await page.setContent(
      `<html><body style="margin:0;background:transparent">${svg.replace('<svg ', `<svg width="${size}" height="${size}" `)}</body></html>`,
    );
    const png = await page.screenshot({ omitBackground: true, clip: { x: 0, y: 0, width: size, height: size } });
    await writeFile(new URL(`static/icons/icon-${size}.png`, here), png);
    console.log(`icon-${size}.png`);
  }
} finally {
  await browser.close();
}
