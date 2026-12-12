/**
 * What: Finds out how far the computer clock is from a reference time
 *   server, trying NTS first, then plain NTP, then giving up and using the
 *   computer clock.
 * Why: The retrieval time in the PDF header and in the record should be the
 *   reference time. Each step down is noted in the record, so a reader can
 *   judge how reliable the time is.
 * Security/quality: Only the chosen time servers are contacted, and they
 *   only learn that a time was asked for. A failure never stops a capture;
 *   it only lowers the stated reliability.
 */
import type { ClockInfo } from '@print-to-pdf/core';
import { ntpMeasure, ntsMeasure, type Measurement } from './nts.ts';

/**
 * Largest clock offset accepted from plain, unprotected NTP. Anyone on the
 * network path can forge an NTP answer; a larger shift is refused and the
 * computer clock is used instead. NTS answers are authenticated and have no
 * such limit.
 */
export const MAX_NTP_OFFSET_MS = 60_000;

/** Built-in choices: national time institutes or operators that offer NTS. */
export const TIME_SOURCES: Readonly<Record<string, { readonly label: string; readonly hosts: readonly string[] }>> = Object.freeze({
  de: { label: 'PTB (DE)', hosts: ['ptbtime1.ptb.de', 'ptbtime2.ptb.de', 'ptbtime3.ptb.de', 'ptbtime4.ptb.de'] },
  at: { label: 'BEV (AT)', hosts: ['bevtime1.metrologie.at', 'bevtime2.metrologie.at'] },
  se: { label: 'Netnod (SE)', hosts: ['nts.netnod.se'] },
  nl: { label: 'TimeNL (NL)', hosts: ['nts.time.nl'] },
});

/** Default time source: Germany's national metrology institute. */
export const DEFAULT_TIME_SOURCE = 'de';

/**
 * What: Checks a time source given by the user: a built-in code or a host
 *   name.
 * Why: Lets users pick another country or their own NTS server.
 * Security/quality: Host names are limited to letters, digits, dots and
 *   hyphens, so nothing else can reach the network code.
 */
export function parseTimeSource(value: string): string | undefined {
  const v = value.trim().toLowerCase();
  if (v in TIME_SOURCES) return v;
  return /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/u.test(v) ? v : undefined;
}

/** Functions that measure; replaceable in tests. */
export interface Measurers {
  readonly nts: (host: string, timeoutMs: number) => Promise<Measurement>;
  readonly ntp: (host: string, timeoutMs: number) => Promise<Measurement>;
}

/**
 * What: Rounds to a tenth of a millisecond.
 * Why: More digits would suggest an accuracy that network time does not have.
 * Security/quality: Pure helper.
 */
function tenth(value: number): number {
  return Math.round(value * 10) / 10;
}

/**
 * What: Measures the clock against one time source.
 * Why: Tries each host with NTS; if none answers, each host with plain NTP;
 *   if none answers, falls back to the computer clock.
 * Security/quality: Returns the clock record and the offset to apply; the
 *   note says why a weaker method was used.
 */
export async function syncClock(
  source: string,
  options: { readonly timeoutMs?: number; readonly measurers?: Measurers } = {},
): Promise<{ clock: ClockInfo; offsetMs: number; problems: readonly string[] }> {
  const hosts = TIME_SOURCES[source]?.hosts ?? [source];
  const timeoutMs = options.timeoutMs ?? 5000;
  const measurers = options.measurers ?? { nts: ntsMeasure, ntp: ntpMeasure };
  const problems: string[] = [];
  for (const host of hosts) {
    try {
      const m = await measurers.nts(host, timeoutMs);
      return {
        clock: { method: 'nts', server: host, offsetMs: tenth(m.offsetMs), roundTripMs: tenth(m.roundTripMs) },
        offsetMs: m.offsetMs,
        problems,
      };
    } catch (error) {
      problems.push(`${host}: ${(error as Error).message}`);
    }
  }
  for (const host of hosts) {
    try {
      const m = await measurers.ntp(host, timeoutMs);
      if (Math.abs(m.offsetMs) > MAX_NTP_OFFSET_MS) {
        problems.push(`${host} (NTP): unprotected answer differs by ${Math.round(m.offsetMs / 1000)} s, refused`);
        continue;
      }
      return {
        clock: { method: 'ntp', server: host, offsetMs: tenth(m.offsetMs), roundTripMs: tenth(m.roundTripMs), note: `NTS failed (${problems[0] ?? ''})` },
        offsetMs: m.offsetMs,
        problems,
      };
    } catch (error) {
      problems.push(`${host} (NTP): ${(error as Error).message}`);
    }
  }
  return { clock: { method: 'system', note: `No time server reached (${problems.at(-1) ?? ''})` }, offsetMs: 0, problems };
}
