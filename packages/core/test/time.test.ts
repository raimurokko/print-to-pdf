/**
 * What: Tests for ISO 8601 and PDF date formatting.
 * Why: Timestamps are part of the evidence; sign and offset errors would make
 *   a record state the wrong time.
 * Security/quality: Uses explicit offsets, so results do not depend on the
 *   time zone of the test machine.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { formatIsoWithOffset, formatPdfDate, localOffsetMinutes } from '../src/index.ts';

const instant = new Date('2026-12-11T21:15:03.789Z');

describe('formatIsoWithOffset', () => {
  it('formats Central European Time', () => assert.equal(formatIsoWithOffset(instant, 60), '2026-12-11T22:15:03+01:00'));
  it('formats UTC as +00:00', () => assert.equal(formatIsoWithOffset(instant, 0), '2026-12-11T21:15:03+00:00'));
  it('formats negative offsets across midnight', () => {
    assert.equal(formatIsoWithOffset(new Date('2026-01-01T02:00:00Z'), -300), '2025-12-31T21:00:00-05:00');
  });
  it('formats half-hour and 45-minute offsets', () => {
    assert.equal(formatIsoWithOffset(instant, 330), '2026-12-12T02:45:03+05:30');
    assert.equal(formatIsoWithOffset(instant, 345), '2026-12-12T03:00:03+05:45');
    assert.equal(formatIsoWithOffset(instant, -570), '2026-12-11T11:45:03-09:30');
  });
  it('uses the machine offset by default and stays parseable', () => {
    const text = formatIsoWithOffset(instant);
    assert.match(text, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}$/);
    assert.equal(new Date(text).getTime(), Math.floor(instant.getTime() / 1000) * 1000);
    assert.equal(typeof localOffsetMinutes(instant), 'number');
  });
  it('rejects invalid dates and offsets', () => {
    assert.throws(() => formatIsoWithOffset(new Date('nope'), 0), RangeError);
    assert.throws(() => formatIsoWithOffset(instant, 19 * 60), RangeError);
    assert.throws(() => formatIsoWithOffset(instant, 0.5), RangeError);
  });
});

describe('formatPdfDate', () => {
  it('formats with offset', () => assert.equal(formatPdfDate(instant, 60), "D:20261211221503+01'00'"));
  it('formats negative offset', () => assert.equal(formatPdfDate(instant, -330), "D:20261211154503-05'30'"));
  it('formats UTC as Z', () => assert.equal(formatPdfDate(instant, 0), 'D:20261211211503Z'));
});
