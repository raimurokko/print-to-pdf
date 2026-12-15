/**
 * What: Decides which PDF/A level a capture is saved at, and builds the
 *   PDF/A-3 copy, using the validator when one is available.
 * Why: PDF/A-2a is the goal; many pages use symbol fonts that only meet
 *   level U or B. The record and the file must claim only the level a
 *   validator confirmed. Without a validator the file is written as 2u and
 *   marked "not validated".
 * Security/quality: Every variant is rebuilt from the browser's own bytes,
 *   so a failed attempt leaves nothing behind. A failing check never stops
 *   the save; it is reported and recorded instead.
 */
import {
  bundleFileName, pdfa3Copy, pdfaVariant, type Capture, type PdfALevel, type PdfAStatus, type PdfAttachment,
} from '@print-to-pdf/core';
import type { Validator } from './validate.ts';

/** Levels tried, best first. */
const LEVELS: readonly PdfALevel[] = ['A', 'U', 'B'];

/** Result for the main PDF/A-2 file. */
export interface SettledPdfA {
  readonly bytes: Uint8Array;
  readonly level: PdfALevel;
  readonly status: PdfAStatus;
  /** True if the validator could not finish; the file is then unchecked. */
  readonly aborted?: boolean;
}

/**
 * What: Turns a part and level into the short form used in records ("2u").
 * Why: Same spelling as veraPDF's --flavour option.
 * Security/quality: Closed set of values.
 */
function flavour(part: 2 | 3, level: PdfALevel): PdfAStatus['target'] {
  return `${part}${level.toLowerCase()}` as PdfAStatus['target'];
}

/**
 * What: Tries levels from `start` down to B until the validator accepts one.
 * Why: Shared by the PDF/A-2 file and the PDF/A-3 copy.
 * Security/quality: Without a validator, returns the start level unvalidated.
 */
export async function settle(
  part: 2 | 3,
  start: PdfALevel,
  build: (level: PdfALevel) => Promise<Uint8Array>,
  validator: Validator,
): Promise<SettledPdfA> {
  if (validator.kind === 'none') {
    return { bytes: await build(start), level: start, status: { target: flavour(part, start), validated: false } };
  }
  for (const level of LEVELS.slice(LEVELS.indexOf(start))) {
    const bytes = await build(level);
    const verdict = await validator.check(bytes, flavour(part, level));
    if (verdict === 'pass') {
      return { bytes, level, status: { target: flavour(part, level), validated: true, validator: validator.label, result: 'pass' } };
    }
    if (verdict === 'error') {
      // The validator could not judge the file: record it as unchecked, at
      // the level the capture itself uses, never as a failure.
      const keep = level === 'A' ? 'U' : level;
      return { bytes: keep === level ? bytes : await build(keep), level: keep, status: { target: flavour(part, keep), validated: false }, aborted: true };
    }
  }
  const level: PdfALevel = 'U';
  return {
    bytes: await build(level),
    level,
    status: { target: flavour(part, level), validated: true, validator: validator.label, result: 'fail' },
  };
}

/**
 * What: Settles the main PDF/A-2 file of a capture.
 * Why: Starts at level A when a validator can confirm it, else writes the
 *   capture's default (level U) unchecked.
 * Security/quality: See settle().
 */
export function settlePdfA2(capture: Capture, validator: Validator): Promise<SettledPdfA> {
  if (validator.kind === 'none') {
    return Promise.resolve({ bytes: capture.pdf, level: capture.pdfaLevel, status: { target: flavour(2, capture.pdfaLevel), validated: false } });
  }
  return settle(2, 'A', (level) => (level === capture.pdfaLevel ? Promise.resolve(capture.pdf) : pdfaVariant(capture, level)), validator);
}

/**
 * What: Builds the PDF/A-3 copy that embeds the finished JSON record.
 * Why: One file that carries both the page and its evidence data.
 * Security/quality: Starts at the level the PDF/A-2 file reached, so the
 *   copy never claims more than the main file.
 */
export function buildPdfA3(
  capture: Capture,
  start: PdfALevel,
  recordJson: Uint8Array,
  validator: Validator,
  article?: Uint8Array,
): Promise<SettledPdfA> {
  const attachments: PdfAttachment[] = [
    {
      name: bundleFileName(capture.baseName, 'evidence-json'),
      mediaType: 'application/json',
      data: recordJson,
      description: 'Evidence record (JSON) for this capture',
      relationship: 'Data',
    },
  ];
  if (article !== undefined) {
    attachments.push({
      name: bundleFileName(capture.baseName, 'article-markdown'),
      mediaType: 'text/markdown',
      data: article,
      description: 'Article text (Markdown), derived from the page; untrusted content',
      relationship: 'Alternative',
    });
  }
  return settle(3, start, (level) => pdfa3Copy(capture, level, attachments), validator);
}
