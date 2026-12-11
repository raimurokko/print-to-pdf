/**
 * What: Formats points in time as ISO 8601 with an explicit UTC offset and as
 *   PDF date strings.
 * Why: An evidence record needs a timestamp that states the local time and the
 *   offset, so a reader can tell both when and in which time zone a page was
 *   saved. "Z"-only timestamps hide the local context; offset-free local times
 *   are ambiguous.
 * Security/quality: Pure functions. The offset can be passed in, so results do
 *   not depend on the machine's time zone in tests.
 */

/**
 * What: Pads a non-negative integer with leading zeros.
 * Why: Every date field has a fixed width in both output formats.
 * Security/quality: Internal helper, only fed with integers computed here.
 */
function pad(value: number, width = 2): string {
  return String(value).padStart(width, '0');
}

/**
 * What: Checks that a value is a real date and that an offset lies within the
 *   range real time zones use.
 * Why: An invalid date would otherwise turn into "NaN" text inside an evidence
 *   record.
 * Security/quality: Fails loudly instead of writing a misleading timestamp.
 */
function assertValid(date: Date, offsetMinutes: number): void {
  if (!(date instanceof Date) || Number.isNaN(date.getTime())) {
    throw new RangeError('Invalid date');
  }
  if (!Number.isInteger(offsetMinutes) || Math.abs(offsetMinutes) > 18 * 60) {
    throw new RangeError('Invalid UTC offset');
  }
}

/**
 * What: Returns the wall-clock fields of a date shifted by an offset.
 * Why: Shifting the instant and then reading UTC fields gives the local fields
 *   for any offset, independent of the machine's own time zone.
 * Security/quality: Pure arithmetic on the timestamp.
 */
function shiftedFields(date: Date, offsetMinutes: number) {
  const shifted = new Date(date.getTime() + offsetMinutes * 60_000);
  return {
    year: shifted.getUTCFullYear(),
    month: shifted.getUTCMonth() + 1,
    day: shifted.getUTCDate(),
    hour: shifted.getUTCHours(),
    minute: shifted.getUTCMinutes(),
    second: shifted.getUTCSeconds(),
  };
}

/**
 * What: Returns the local UTC offset in minutes for a date (east of UTC is
 *   positive, e.g. +60 for Central European Time).
 * Why: The JavaScript API returns the opposite sign; this keeps the sign
 *   convention of ISO 8601 in one place.
 * Security/quality: Uses the date itself, so daylight saving time is honoured.
 */
export function localOffsetMinutes(date: Date): number {
  const offset = -date.getTimezoneOffset();
  return offset === 0 ? 0 : offset;
}

/**
 * What: Formats a date as ISO 8601 with seconds and offset, for example
 *   "2026-12-11T22:15:03+01:00".
 * Why: This is the timestamp shown in the PDF header and stored in the
 *   evidence record; it is both human-readable and machine-readable.
 * Security/quality: Rejects invalid dates and impossible offsets. Seconds
 *   precision is deliberate: finer values would suggest an accuracy the
 *   capture process does not have.
 */
export function formatIsoWithOffset(date: Date, offsetMinutes = localOffsetMinutes(date)): string {
  assertValid(date, offsetMinutes);
  const f = shiftedFields(date, offsetMinutes);
  const sign = offsetMinutes < 0 ? '-' : '+';
  const abs = Math.abs(offsetMinutes);
  return (
    `${pad(f.year, 4)}-${pad(f.month)}-${pad(f.day)}` +
    `T${pad(f.hour)}:${pad(f.minute)}:${pad(f.second)}` +
    `${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`
  );
}

/**
 * What: Formats a date as a PDF date string, for example
 *   "D:20261211221503+01'00'".
 * Why: The PDF document information dictionary (CreationDate, ModDate) uses
 *   this format, not ISO 8601.
 * Security/quality: Same validation as the ISO formatter, so both values in
 *   one evidence record always describe the same instant.
 */
export function formatPdfDate(date: Date, offsetMinutes = localOffsetMinutes(date)): string {
  assertValid(date, offsetMinutes);
  const f = shiftedFields(date, offsetMinutes);
  const abs = Math.abs(offsetMinutes);
  const zone = offsetMinutes === 0 ? 'Z' : `${offsetMinutes < 0 ? '-' : '+'}${pad(Math.floor(abs / 60))}'${pad(abs % 60)}'`;
  return (
    `D:${pad(f.year, 4)}${pad(f.month)}${pad(f.day)}` +
    `${pad(f.hour)}${pad(f.minute)}${pad(f.second)}${zone}`
  );
}
