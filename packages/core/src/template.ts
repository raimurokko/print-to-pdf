/**
 * What: Builds the HTML header and footer templates that the browser prints on
 *   every PDF page: title and retrieval time at the top, full URL and page
 *   numbers at the bottom.
 * Why: Each page of an evidence PDF must show where and when it was captured,
 *   even if it is printed or shared on its own.
 * Security/quality: The title and the URL come from the web page. They are
 *   cleaned and HTML-escaped before they enter the template, so a page cannot
 *   inject markup, scripts or the browser's placeholder classes
 *   ("pageNumber", "title", "url") into its own evidence.
 */

import { HEADER_FOOTER_FONT_PX, MARGIN_MM } from './layout.ts';
import { TLP_LABELS, type TlpLabel } from './marking.ts';
import { messagesFor, type Locale } from './messages.ts';
import { cleanText } from './text.ts';

/** Longest title shown in the header, in characters; CSS also cuts with "…". */
const MAX_TITLE_CHARS = 300;

/**
 * What: Escapes the five HTML special characters and the backtick.
 * Why: Text from a web page must be shown as text, never parsed as HTML.
 * Security/quality: Core injection defence for the templates. "&" is replaced
 *   first, so existing entities are shown literally instead of being decoded.
 */
export function escapeHtml(value: string): string {
  return value
    .replace(/&/gu, '&amp;')
    .replace(/</gu, '&lt;')
    .replace(/>/gu, '&gt;')
    .replace(/"/gu, '&quot;')
    .replace(/'/gu, '&#39;')
    .replace(/`/gu, '&#96;');
}

/** Inline style of the outer box; side padding matches the page margins. */
const BOX_STYLE =
  `box-sizing:border-box;width:100%;padding:0 ${MARGIN_MM.right}mm 0 ${MARGIN_MM.left}mm;` +
  `font-family:Helvetica,Arial,sans-serif;font-size:${HEADER_FOOTER_FONT_PX}px;color:#000;` +
  'display:flex;justify-content:space-between;gap:4mm;';

/** Text colour of each TLP label on its black background, as set by FIRST's TLP 2.0. */
const TLP_COLOURS: Readonly<Record<TlpLabel, string>> = {
  'TLP:CLEAR': '#FFFFFF',
  'TLP:GREEN': '#33FF00',
  'TLP:AMBER': '#FFC000',
  'TLP:AMBER+STRICT': '#FFC000',
  'TLP:RED': '#FF2B2B',
};

/**
 * What: Returns the TLP label as a small coloured badge.
 * Why: TLP 2.0 asks for the label to be visible on every page, in its
 *   colour on black, so that a printed or forwarded page still says who may
 *   receive it.
 * Security/quality: Only the five known labels are accepted; anything else
 *   throws, so no page text can end up in this markup. The badge forces its
 *   colours to print, because evidence PDFs are otherwise printed without
 *   backgrounds.
 */
export function tlpBadge(tlp: TlpLabel): string {
  if (!TLP_LABELS.includes(tlp)) throw new TypeError('Unknown TLP label');
  return (
    `<span style="flex:0 0 auto;white-space:nowrap;font-weight:bold;background:#000;color:${TLP_COLOURS[tlp]};` +
    `padding:0 1.5mm;-webkit-print-color-adjust:exact;print-color-adjust:exact;">${escapeHtml(tlp)}</span>`
  );
}

/** Input for the header template. */
export interface HeaderInput {
  /** Page title as read from the page; untrusted. */
  readonly title: string;
  /** Retrieval time, already formatted as ISO 8601 with offset. */
  readonly retrievedAt: string;
  readonly locale: Locale;
  /** TLP label shown at the right; defaults to TLP:CLEAR. */
  readonly tlp?: TlpLabel;
}

/** Input for the footer template. */
export interface FooterInput {
  /** URL of the printed page, without login data; untrusted. */
  readonly url: string;
  readonly locale: Locale;
  /** TLP label shown before the page number; defaults to TLP:CLEAR. */
  readonly tlp?: TlpLabel;
}

/**
 * What: Returns the header: page title on the left, "Abgerufen: <time>" /
 *   "Retrieved: <time>" and the TLP label on the right.
 * Why: Title and time identify the capture at a glance.
 * Security/quality: Title is cleaned, shortened and escaped; the timestamp is
 *   escaped as well, although it is produced by this tool. No external
 *   resources are referenced.
 */
export function headerTemplate({ title, retrievedAt, locale, tlp = 'TLP:CLEAR' }: HeaderInput): string {
  const m = messagesFor(locale);
  const cleaned = [...cleanText(title)].slice(0, MAX_TITLE_CHARS).join('');
  const shown = cleaned === '' ? m.untitled : cleaned;
  return (
    `<div style="${BOX_STYLE}align-items:flex-start;">` +
    `<span style="flex:1 1 auto;min-width:0;overflow:hidden;white-space:nowrap;text-overflow:ellipsis;">${escapeHtml(shown)}</span>` +
    `<span style="flex:0 0 auto;white-space:nowrap;">${escapeHtml(m.retrieved)}: ${escapeHtml(retrievedAt)}</span>` +
    tlpBadge(tlp) +
    '</div>'
  );
}

/**
 * What: Returns the footer: the full URL on the left (wrapping if needed),
 *   the TLP label and "Seite x/y" / "Page x of y" on the right.
 * Why: The full address is part of the evidence; it is not shortened.
 * Security/quality: The URL is escaped. Page numbers use the browser's own
 *   placeholder elements, which are the only markup not produced by escaping.
 */
export function footerTemplate({ url, locale, tlp = 'TLP:CLEAR' }: FooterInput): string {
  const m = messagesFor(locale);
  return (
    `<div style="${BOX_STYLE}align-items:flex-end;">` +
    `<span style="flex:1 1 auto;min-width:0;overflow-wrap:anywhere;word-break:break-all;">${escapeHtml(cleanText(url))}</span>` +
    tlpBadge(tlp) +
    `<span style="flex:0 0 auto;white-space:nowrap;">${escapeHtml(m.pagePrefix)}<span class="pageNumber"></span>` +
    `${escapeHtml(m.pageSeparator)}<span class="totalPages"></span></span>` +
    '</div>'
  );
}
