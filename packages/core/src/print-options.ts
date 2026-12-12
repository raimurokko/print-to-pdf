/**
 * What: Builds the complete option set for printing a page to PDF through the
 *   browser's DevTools protocol (`Page.printToPDF`).
 * Why: The command-line tool and the browser extension must produce identical
 *   PDFs: print stylesheet, no backgrounds, A4, same margins, same header and
 *   footer.
 * Security/quality: Validates the URL (web pages only) and removes login data
 *   before it is printed. The object is frozen so callers cannot change one
 *   capture's settings by accident.
 */

import { A4_MM, MARGIN_MM, mmToInch } from './layout.ts';
import type { Locale } from './messages.ts';
import { footerTemplate, headerTemplate } from './template.ts';
import { parseWebUrl, redactUrl } from './text.ts';
import { formatIsoWithOffset } from './time.ts';
import { DEFAULT_TLP, type TlpLabel } from './marking.ts';

/** Parameters for `Page.printToPDF`, as far as this tool sets them. */
export interface PrintToPdfParams {
  readonly landscape: boolean;
  readonly displayHeaderFooter: boolean;
  readonly printBackground: boolean;
  readonly scale: number;
  readonly paperWidth: number;
  readonly paperHeight: number;
  readonly marginTop: number;
  readonly marginBottom: number;
  readonly marginLeft: number;
  readonly marginRight: number;
  readonly preferCSSPageSize: boolean;
  readonly headerTemplate: string;
  readonly footerTemplate: string;
  readonly generateTaggedPDF: boolean;
  readonly generateDocumentOutline: boolean;
}

/** Everything a caller needs to print one page. */
export interface PrintSettings {
  /** CSS media type to emulate before printing (`Emulation.setEmulatedMedia`). */
  readonly media: 'print';
  /** Parameters for `Page.printToPDF`. */
  readonly pdf: PrintToPdfParams;
}

/** Input for buildPrintSettings. */
export interface PrintInput {
  /** URL of the page being printed (after redirects); untrusted. */
  readonly url: string;
  /** Page title; untrusted. */
  readonly title: string;
  /** Time of retrieval. */
  readonly retrievedAt: Date;
  /** UTC offset in minutes; defaults to the machine's offset at that time. */
  readonly offsetMinutes?: number;
  readonly locale: Locale;
  /** TLP label printed on every page; defaults to TLP:CLEAR. */
  readonly tlp?: TlpLabel;
}

/**
 * What: Returns the frozen print settings for one page.
 * Why: `printBackground: false` saves ink and removes decorative images;
 *   `preferCSSPageSize: false` enforces A4 even if a page asks for another
 *   size, so all evidence PDFs look the same. Tagged PDF and an outline keep
 *   the text structure, which helps later machine reading.
 * Security/quality: Throws a TypeError for non-web URLs instead of printing
 *   them; the URL in the footer has no user name or password.
 */
export function buildPrintSettings(input: PrintInput): PrintSettings {
  const url = parseWebUrl(input.url);
  if (url === undefined) throw new TypeError('Only http and https pages can be printed');
  const retrievedAt =
    input.offsetMinutes === undefined
      ? formatIsoWithOffset(input.retrievedAt)
      : formatIsoWithOffset(input.retrievedAt, input.offsetMinutes);
  const pdf: PrintToPdfParams = {
    landscape: false,
    displayHeaderFooter: true,
    printBackground: false,
    scale: 1,
    paperWidth: mmToInch(A4_MM.width),
    paperHeight: mmToInch(A4_MM.height),
    marginTop: mmToInch(MARGIN_MM.top),
    marginBottom: mmToInch(MARGIN_MM.bottom),
    marginLeft: mmToInch(MARGIN_MM.left),
    marginRight: mmToInch(MARGIN_MM.right),
    preferCSSPageSize: false,
    headerTemplate: headerTemplate({ title: input.title, retrievedAt, locale: input.locale, tlp: input.tlp ?? DEFAULT_TLP }),
    footerTemplate: footerTemplate({ url: redactUrl(url), locale: input.locale, tlp: input.tlp ?? DEFAULT_TLP }),
    generateTaggedPDF: true,
    generateDocumentOutline: true,
  };
  return Object.freeze({ media: 'print', pdf: Object.freeze(pdf) });
}
