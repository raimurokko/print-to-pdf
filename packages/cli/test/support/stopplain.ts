/**
 * What: Describes and starts the small processes that register folders for
 *   removal on a stop signal, get a real signal, and report what they did
 *   (see stopplain-child.ts).
 * Why: The clean-up ends its process, so each case needs one of its own; and
 *   only from outside can one see what is left once that process is gone.
 * Security/quality: Everything lies below a private folder of the test. A
 *   process gets two variables and nothing else of the computer's. Only
 *   processes started here are signalled or ended.
 */
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, lstatSync } from 'node:fs';
import { join } from 'node:path';

/** How removing one folder goes wrong; without "tries", "forMs" and "vanishes" it does so for good. */
export interface Refusal {
  /** The code of the error; without one the removal says it worked although the folder is still there. */
  readonly code?: string;
  /** So many tries go wrong, the next one is the real removal. */
  readonly tries?: number;
  /** Every try goes wrong for so many milliseconds after the first one. */
  readonly forMs?: number;
  /** The first try takes so many milliseconds before it goes wrong, as with a very large folder. */
  readonly slowMs?: number;
  /** The folder is gone although the error came, as when another removal was quicker. */
  readonly vanishes?: true;
}

/** One folder of a run; registered for removal unless "forgotten". */
export interface Folder {
  readonly name: string;
  /** How many files are in it; two if not given. */
  readonly files?: number;
  /** It was never made, was removed before the signal without the registration knowing, or its registration was taken back. */
  readonly before?: 'never made' | 'gone' | 'forgotten';
  /** "under way": removePlain is removing it when the signal comes; "failed": removePlain could not and has said so. */
  readonly removal?: 'under way' | 'failed';
  readonly refuse?: Refusal;
  /** Looking whether it is there fails with this code. */
  readonly lookFails?: string;
  /** Rights that really keep it from being removed: of the folder above it, or of a folder in it. */
  readonly locked?: 'above' | 'inside';
  /** Another thread really puts new files into it, until so many milliseconds after the signal. */
  readonly busyMs?: number;
  /** Nobody is told when it stays, or being told fails. */
  readonly stays?: 'nobody' | 'throws';
}

/** What one process does. */
export interface Plan {
  readonly dir: string;
  readonly folders: readonly Folder[];
  /** Steps registered after the folders, by name; one called "throws" fails. */
  readonly steps?: readonly string[];
  /** Signals the process sends itself at its second try to remove something. */
  readonly further?: readonly NodeJS.Signals[];
  /** The system the process takes itself to be on; the real one if not given. */
  readonly platform?: NodeJS.Platform;
}

/** What a process tells before it ends. */
export interface Account {
  /** Steps, first tries and messages in their order: "step x", "try x", "told x". */
  readonly order: readonly string[];
  /** What was told about folders that stay. */
  readonly told: ReadonlyArray<{ readonly folder: string; readonly code: string | null; readonly isError: boolean }>;
  /** Tries to remove each folder. */
  readonly tries: Readonly<Record<string, number>>;
  /** Milliseconds from the first clean-up step to the end of the process. */
  readonly ms: number;
  /** How many folders removePlain was still removing when the clean-up began. */
  readonly underWay: number;
}

/** How a process ended, what it told, and which of its folders are still there. */
export interface Ended extends Account {
  readonly code: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly left: readonly string[];
}

/** On Windows a signal from another process ends the tool at once, so these tests cannot bring one about there; Ctrl+C in a terminal is not covered. */
export const NO_SIGNALS = process.platform === 'win32' ? 'no catchable stop signals from another process on Windows' : false;
/** Root may remove what rights would keep others from removing. */
export const NO_RIGHTS = NO_SIGNALS !== false ? NO_SIGNALS : process.getuid?.() === 0 ? 'root may remove everything' : false;

const CHILD = join(import.meta.dirname, 'stopplain-child.ts');
/** Longest wait for one process; several times what the clean-up may take. */
const RUN_LIMIT_MS = 30_000;
/** How many processes go side by side. */
const SIDE_BY_SIDE = 3;

/** Where a folder of a plan lies; one locked from above has a folder of its own above it. */
export const pathOf = (dir: string, folder: Folder): string => (folder.locked === 'above' ? join(dir, `above-${folder.name}`, folder.name) : join(dir, folder.name));

let running = 0;
const waiting: Array<() => void> = [];

/**
 * What: Waits until fewer than the allowed number of processes run, does the
 *   job, and lets the next one go.
 * Why: Tests of this file go side by side, and some start many processes.
 * Security/quality: The place is given back even if the job fails.
 */
async function inTurn<T>(job: () => Promise<T>): Promise<T> {
  if (running >= SIDE_BY_SIDE) await new Promise<void>((go) => waiting.push(go));
  else running += 1;
  try {
    return await job();
  } finally {
    const next = waiting.shift();
    if (next === undefined) running -= 1;
    else next();
  }
}

/**
 * What: Starts a process for a plan, sends it the signal once it is ready
 *   (or some milliseconds later), waits for its end and looks what is left.
 * Why: See the module comment.
 * Security/quality: A process that does not end in time is killed, and that
 *   shows in the result. Rights taken away are given back before looking, so
 *   a folder nobody may see is not taken for one that is gone.
 */
export function stopWith(plan: Plan, signal: NodeJS.Signals = 'SIGINT', afterMs = 0): Promise<Ended> {
  return inTurn(async () => {
    const child = spawn(process.execPath, [CHILD, JSON.stringify(plan)], { env: { PATH: process.env['PATH'] ?? '', TMPDIR: plan.dir }, stdio: ['ignore', 'pipe', 'pipe'] });
    let [out, err, sent] = ['', '', false];
    const begun = performance.now();
    // When it was ready and when it got the signal, to tell a slow start from a clean-up that does not end.
    const times: string[] = [];
    const note = (what: string): void => void times.push(`${what} after ${Math.round(performance.now() - begun)} ms`);
    const send = (): void => {
      note('signal');
      child.kill(signal);
    };
    const timer = setTimeout(() => child.kill('SIGKILL'), RUN_LIMIT_MS);
    child.stderr.on('data', (d: Buffer) => void (err += d.toString()));
    child.stdout.on('data', (d: Buffer) => {
      out += d.toString();
      if (sent || !out.startsWith('ready\n')) return;
      sent = true;
      note('ready');
      if (afterMs === 0) send();
      else setTimeout(send, afterMs);
    });
    try {
      const [code, by] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve, reject) => {
        child.once('error', reject);
        child.once('close', (c, s) => resolve([c, s]));
      });
      for (const f of plan.folders) {
        if (f.locked === 'above') chmodSync(join(plan.dir, `above-${f.name}`), 0o700);
        if (f.locked === 'inside' && existsSync(join(pathOf(plan.dir, f), 'inside'))) chmodSync(join(pathOf(plan.dir, f), 'inside'), 0o700);
      }
      const last = out.split('\n')[1] ?? '';
      if (last === '') throw new Error(`the process gave no account (exit code ${String(code)}, signal ${String(by)}; ${[...times, 'end'].join(', ')} after ${Math.round(performance.now() - begun)} ms): ${err}`);
      const left = plan.folders.filter((f) => lstatSync(pathOf(plan.dir, f), { throwIfNoEntry: false }) !== undefined).map((f) => f.name);
      return { ...(JSON.parse(last) as Account), code, signal: by, left };
    } finally {
      clearTimeout(timer);
    }
  });
}
