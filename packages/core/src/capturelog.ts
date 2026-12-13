/**
 * What: The capture log: every step of one capture with start, end and
 *   result, plus the environment (operating system, runtime, browser), the
 *   settings that shaped the result, the filter lists and the state of the
 *   built-in reference data. Saved as capture-log.json and listed in the
 *   manifest, so the time-stamp covers it.
 * Why: For a court, "how was this made" matters as much as "what does it
 *   show". A written, time-stamped record of the procedure lets an expert
 *   repeat it or find where something could have gone wrong (ISO/IEC 27037:
 *   documented, repeatable acquisition).
 * Security/quality: Holds no personal data: no user or computer name, no
 *   folder paths, no IP addresses, no page content. Step details are short
 *   texts from the tool itself, capped in length. Times come from the same
 *   corrected clock as the retrieval time.
 */
import { formatIsoWithOffset, localOffsetMinutes } from './time.ts';
import { TOOL_NAME, TOOL_VERSION } from './version.ts';

export const CAPTURE_LOG_SCHEMA = 'print-to-pdf/capture-log';
export const CAPTURE_LOG_SCHEMA_VERSION = 1;
/** Fixed file name inside a capture folder. */
export const CAPTURE_LOG_NAME = 'capture-log.json';

/** One step of a capture. */
export interface LogStep {
  readonly step: string;
  readonly startedAt: string;
  readonly endedAt: string;
  readonly durationMs: number;
  readonly result: 'ok' | 'failed' | 'skipped';
  readonly detail?: string;
}

/** Where the capture was made (no names, no paths). */
export interface LogEnvironment {
  readonly os: string;
  readonly arch: string;
  readonly runtime: string;
  readonly browser?: string;
}

/** The whole capture log. */
export interface CaptureLog {
  readonly schema: typeof CAPTURE_LOG_SCHEMA;
  readonly schemaVersion: typeof CAPTURE_LOG_SCHEMA_VERSION;
  readonly id: string;
  /** Fixed identifier of the capture (UUID), as in the record. */
  readonly captureId?: string;
  readonly tool: { readonly name: string; readonly version: string; readonly source: 'cli' | 'extension' };
  /** Start of the first step and end of the last one. */
  readonly collection?: { readonly startedAt: string; readonly endedAt: string };
  readonly environment: LogEnvironment;
  /** Settings that shaped the result (switches, limits, chosen services). */
  readonly settings: Readonly<Record<string, string | number | boolean>>;
  /** Filter lists in use, if any. */
  readonly filterLists?: { readonly lists: readonly string[]; readonly fetchedAt: string; readonly sha256: string };
  /** State of the built-in reference data (see references.json). */
  readonly references?: ReadonlyArray<{ readonly id: string; readonly asOf?: string; readonly checkedAt: string }>;
  readonly steps: readonly LogStep[];
  /** Steps that happen after this log is written and are recorded elsewhere. */
  readonly followingSteps: readonly string[];
}

const MAX_DETAIL = 300;
const MAX_STEPS = 100;

/**
 * What: Records steps with their times while a capture runs.
 * Why: One small helper for the browser part and the saving part alike.
 * Security/quality: A failing step is recorded and its error passed on
 *   unchanged; details are shortened. The clock is injected, so the times
 *   match the corrected retrieval time.
 */
export class StepLog {
  private readonly now: () => Date;
  private readonly list: LogStep[] = [];

  constructor(now: () => Date = () => new Date()) {
    this.now = now;
  }

  /** Runs `work` as a named step and records it. */
  async run<T>(step: string, work: () => Promise<T> | T, detail?: (result: T) => string | undefined): Promise<T> {
    const start = this.now();
    try {
      const result = await work();
      this.add(step, start, 'ok', detail?.(result));
      return result;
    } catch (error) {
      this.add(step, start, 'failed', error instanceof Error ? error.message : String(error));
      throw error;
    }
  }

  /** Records a short step that needs no timing of its own. */
  note(step: string, detail?: string): void {
    this.add(step, this.now(), 'ok', detail);
  }

  /** Records a step that was left out on purpose. */
  skip(step: string, reason: string): void {
    this.add(step, this.now(), 'skipped', reason);
  }

  /** The steps so far. */
  get steps(): readonly LogStep[] {
    return [...this.list];
  }

  private add(step: string, start: Date, result: LogStep['result'], detail?: string): void {
    if (this.list.length >= MAX_STEPS) return;
    const end = this.now();
    const clean = detail === undefined ? undefined : detail.replace(/\p{Cc}/gu, ' ').slice(0, MAX_DETAIL);
    this.list.push({
      step,
      startedAt: formatIsoWithOffset(start, localOffsetMinutes(start)),
      endedAt: formatIsoWithOffset(end, localOffsetMinutes(end)),
      durationMs: Math.max(0, end.getTime() - start.getTime()),
      result,
      ...(clean === undefined || clean === '' ? {} : { detail: clean }),
    });
  }
}

/**
 * What: Builds the capture log for one capture.
 * Why: A fixed shape (see schema/capture-log-v1.schema.json).
 * Security/quality: Pure; copies only the given values.
 */
export function buildCaptureLog(input: {
  readonly id: string;
  readonly captureId?: string;
  readonly source: 'cli' | 'extension';
  readonly environment: LogEnvironment;
  readonly settings: Readonly<Record<string, string | number | boolean>>;
  readonly filterLists?: CaptureLog['filterLists'];
  readonly references?: CaptureLog['references'];
  readonly steps: readonly LogStep[];
  readonly followingSteps?: readonly string[];
}): CaptureLog {
  return {
    schema: CAPTURE_LOG_SCHEMA,
    schemaVersion: CAPTURE_LOG_SCHEMA_VERSION,
    id: input.id,
    ...(input.captureId === undefined ? {} : { captureId: input.captureId }),
    tool: { name: TOOL_NAME, version: TOOL_VERSION, source: input.source },
    ...(input.steps.length === 0
      ? {}
      : { collection: { startedAt: (input.steps[0] as LogStep).startedAt, endedAt: (input.steps[input.steps.length - 1] as LogStep).endedAt } }),
    environment: { ...input.environment },
    settings: { ...input.settings },
    ...(input.filterLists === undefined ? {} : { filterLists: input.filterLists }),
    ...(input.references === undefined ? {} : { references: input.references.map((r) => ({ id: r.id, ...(r.asOf === undefined ? {} : { asOf: r.asOf }), checkedAt: r.checkedAt })) }),
    steps: [...input.steps],
    followingSteps: [...(input.followingSteps ?? ['manifest', 'timestamp'])],
  };
}
