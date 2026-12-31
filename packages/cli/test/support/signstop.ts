/**
 * What: Starts "case sign" or "case init" in a process of its own, sends it a
 *   signal at one place, and tells how it ended and what it said.
 * Why: The tests at the points, at every state of the disk and of a sudden
 *   end lie in different files, but stop a run in the same way.
 * Security/quality: Test fixture only. Each process gets a short list of
 *   variables and temporary folders of its own; one that never ends is
 *   killed.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { ownTemp, type Point, type TestCase } from './signing.ts';
import type { Command, Ending } from './signsteps.ts';

const CHILD = join(import.meta.dirname, 'sign-child.ts');
/** Longest wait for one process, so one that never ends fails instead. */
const LIMIT_MS = 60_000;
/** The exit code each signal gives. */
export const CODES = { SIGINT: 130, SIGTERM: 143, SIGHUP: 129 } as const;
const temp = ownTemp();

/** What the process is asked for besides the command (see sign-child.ts). */
export interface Asked {
  readonly point?: Point;
  readonly keepsKeyFile?: boolean;
  /** Nobody in it listens for what became of the key. */
  readonly silent?: boolean;
  readonly state?: number | 'list';
  readonly during?: string;
  readonly raced?: string;
}

/** How a process ended and what it said. */
export interface Stopped {
  readonly code: number | null;
  readonly by: NodeJS.Signals | null;
  readonly out: string;
  readonly err: string;
}

/**
 * What: Makes a key in a process of its own and sends it a signal once it
 *   says "line"; "meanwhile" happens just before. Without a signal it only
 *   waits for the end.
 * Why: A signal ends the whole process, so it cannot be the one of the
 *   tests.
 * Security/quality: The process gets a short list of variables and
 *   temporary folders of its own; one that never ends is killed. A run that
 *   never says the line fails the test.
 */
export async function stopped(c: TestCase, command: Command, asked: Asked, line: string, signal?: NodeJS.Signals, meanwhile: () => void = () => undefined): Promise<Stopped> {
  const kept = Object.fromEntries(['PATH', 'SystemRoot', 'SYSTEMROOT'].flatMap((n) => (process.env[n] === undefined ? [] : [[n, process.env[n]]])));
  const child = spawn(process.execPath, [CHILD, JSON.stringify({ base: c.base, command, point: '', layout: c.layout, ...asked })], { env: { ...kept, HOME: temp, USERPROFILE: temp, TMPDIR: temp, TMP: temp, TEMP: temp }, stdio: ['ignore', 'pipe', 'pipe'] });
  let [out, err, held] = ['', '', false];
  let failed: unknown;
  const timer = setTimeout(() => child.kill('SIGKILL'), LIMIT_MS);
  child.stderr.on('data', (d: Buffer) => void (err += d.toString()));
  child.stdout.on('data', (d: Buffer) => {
    out += d.toString();
    if (held || !out.includes(`${line}\n`)) return;
    held = true;
    try {
      meanwhile();
    } catch (error) {
      failed = error;
    }
    if (signal !== undefined) child.kill(signal);
  });
  try {
    const [code, by] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve, reject) => {
      child.once('error', reject);
      child.once('close', (x, s) => resolve([x, s]));
    });
    if (failed !== undefined) throw failed;
    assert.ok(held, `the run never said "${line}": ${out}${err}`);
    return { code, by, out, err };
  } finally {
    clearTimeout(timer);
  }
}

/** Runs to a point and sends the signal there (test helper). */
export const stoppedAt = (c: TestCase, command: Command, point: Point, signal: NodeJS.Signals, asked: Asked = {}, meanwhile?: () => void): Promise<Stopped> => stopped(c, command, { ...asked, point }, `at ${point}`, signal, meanwhile);

/** Shows that a run ended with that exit code; if not, the message has all it said (test helper). */
export const ended = (r: Stopped, code: number, why = ''): void => assert.equal(r.code, code, `${why} exit code ${r.code} (${r.by}), not ${code}:\n${r.out}${r.err}`);

/** What the listener was told, in order (test helper). */
export const saidIn = (r: Stopped): (string | undefined)[] => [...r.out.matchAll(/^stop (.*)$/gmu)].map((m) => m[1]);

/** Shows that the listener was told what became of the key, or nothing without one (test helper). */
export function told(r: Stopped, ending: Ending, silent: boolean, mayBeSilent = false): void {
  const said = saidIn(r);
  // Before there is a key, and once it is in place, nothing has to be said.
  if (silent || ((mayBeSilent || ending === 'whole') && said.length === 0)) assert.deepEqual(said, []);
  else assert.deepEqual(said, [ending === 'before' ? 'taken-back' : 'finish-later']);
}

/** The signal for each command, so that two kinds are tried. */
export const RUNS = [['sign', 'SIGINT'], ['init', 'SIGTERM']] as const;
