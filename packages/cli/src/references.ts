/**
 * What: Reads references.json, the list of outside data this tool relies
 *   on (trusted-list keys, veraPDF image, time servers, filter lists …)
 *   with the dates of their content, last change and last check.
 * Why: Whether a capture can be trusted also depends on how current this
 *   data was. Captures and "--version" state those dates; old checks lead
 *   to a warning.
 * Security/quality: The file ships with the tool and is only read, never
 *   written, at run time. If it is missing or broken, the tool still works
 *   and simply states nothing about it.
 */
import { readFileSync } from 'node:fs';

/** One reference as stored in references.json. */
export interface Reference {
  readonly id: string;
  readonly name: string;
  /** German name for German output. */
  readonly nameDe?: string;
  readonly source: string;
  readonly value: unknown;
  readonly asOf?: string;
  readonly updatedAt: string;
  readonly checkedAt: string;
  readonly validUntil?: string;
  readonly checkEveryDays: number;
  readonly note?: string;
}

/** Where the file sits next to the packages. */
export const REFERENCES_URL = new URL('../../../references.json', import.meta.url);

/**
 * What: Loads the references, or an empty list.
 * Why: Used by the trusted-list check and by "--version".
 * Security/quality: Only entries with the expected fields are kept.
 */
export function loadReferences(url: URL = REFERENCES_URL): Reference[] {
  try {
    const data = JSON.parse(readFileSync(url, 'utf8')) as { schema?: unknown; references?: unknown };
    if (data.schema !== 'print-to-pdf/references' || !Array.isArray(data.references)) return [];
    return (data.references as Reference[]).filter((r) => typeof r.id === 'string' && typeof r.updatedAt === 'string' && typeof r.checkedAt === 'string');
  } catch {
    return [];
  }
}

/** Days between a date ("2026-12-13") and now. */
export function ageInDays(date: string, now: Date = new Date()): number {
  const then = Date.parse(date);
  return Number.isNaN(then) ? Number.POSITIVE_INFINITY : Math.floor((now.getTime() - then) / 86_400_000);
}

/**
 * What: Lists references whose last check is older than twice their check
 *   interval.
 * Why: A tool that has not been updated for a long time may rely on keys
 *   or addresses that changed; the user should know.
 * Security/quality: Pure; the grace period avoids warnings for a release a
 *   few days late.
 */
export function overdue(references: readonly Reference[], now: Date = new Date()): Reference[] {
  return references.filter((r) => ageInDays(r.checkedAt, now) > 2 * r.checkEveryDays);
}
