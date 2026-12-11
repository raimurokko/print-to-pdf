/**
 * What: Page geometry shared by the print options and the header and footer
 *   templates.
 * Why: The templates must line up with the page margins; keeping the numbers
 *   in one place stops the two from drifting apart.
 * Security/quality: Constants only.
 */

/** Millimetres per inch; the printing protocol measures paper in inches. */
export const MM_PER_INCH = 25.4;

/** ISO 216 A4 paper in millimetres. */
export const A4_MM = { width: 210, height: 297 } as const;

/**
 * Page margins in millimetres. Top and bottom leave room for the header and a
 * footer whose full URL may wrap onto up to three lines.
 */
export const MARGIN_MM = { top: 20, bottom: 22, left: 15, right: 15 } as const;

/** Font size of header and footer in CSS pixels; the default would be zero. */
export const HEADER_FOOTER_FONT_PX = 8;

/**
 * What: Converts millimetres to inches, rounded to four decimals.
 * Why: The printing protocol expects inches; rounding keeps the option object
 *   readable and stable in tests.
 * Security/quality: Pure arithmetic.
 */
export function mmToInch(mm: number): number {
  return Math.round((mm / MM_PER_INCH) * 10_000) / 10_000;
}
